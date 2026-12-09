"""Findings: the current state of one rule (and sub-check) on one resource, plus one check row per scan.

A scan writes the resource, its finding and the check in one atomic batch on the resource's shard, so a
retried shard can never leave a finding and its timeline out of step.
"""
from __future__ import annotations

from . import keys
from .client import Put
from .paging import Plan, page

PLANS = {
    "status": Plan("fnd_status", ("status",), ("sev_rank", "last_seen", "rkey", "fid"), descending=True),
    "rule": Plan("fnd_rule", ("rule_id", "status"), ("rkey", "fid")),
    "category": Plan("fnd_rule", ("status",), ("rule_id", "rkey", "fid")),
    "compartment": Plan("fnd_cmp", ("cmp_key", "status"), ("rkey", "fid")),
    "facet": Plan("fnd_facet", ("facets[]", "status"), ("rkey", "fid")),
    "seen": Plan("fnd_seen", (), ("last_seen", "rkey", "fid"), descending=True),
}
PAIRS_PER_BATCH = 24   # 1 resource + 24 x (finding, check) fits NoSQL's 50-operation WriteMultiple
SUMMARY_FIELDS = ("rule_name", "resource_name", "resource_id", "compartment_id", "compartment_path", "resource_type",
                  "region", "lifecycle", "remediation", "details", "plugin")


def finding_row(tid: str, finding: dict, *, now_ms: int, service: str, ancestors=(), cis: dict | None = None,
                previous: dict | None = None, segments: list | None = None) -> dict:
    """`finding` is the scanner's finding dict (guard.findings.build_finding plus status and run_id)."""
    resource_id, check = finding["resource_id"], finding.get("check")
    resolved = finding.get("status") == "RESOLVED"
    severity = finding["severity"].upper()
    region, rtype = finding.get("region"), finding.get("resource_type")
    first = (previous or {}).get("first_seen") or (keys.to_ms(finding["first_seen"]) if finding.get("first_seen") else now_ms)
    cis = cis or {}
    return {
        "tid": tid, "rkey": keys.rkey(resource_id), "fid": keys.fid(finding["rule_id"], check),
        "fkey": keys.finding_key(finding["rule_id"], resource_id, check),
        "rule_id": finding["rule_id"], "rule_check": check,
        "cis_control": cis.get("control"), "cis_level": cis.get("level"),
        "status": "RESOLVED" if resolved else "OPEN", "severity": severity, "sev_rank": keys.SEV_RANK[severity],
        "state": finding.get("state"), "first_seen": first, "last_seen": now_ms,
        "resolved_at": now_ms if resolved else None, "last_run": finding.get("run_id"), "segments": segments or [],
        "rtype": rtype, "service": service, "region": region, "cmp_key": keys.short(finding.get("compartment_id")),
        "message": (finding.get("message") or "")[:1000],
        "summary": {k: finding.get(k) for k in SUMMARY_FIELDS if finding.get(k) is not None},
        "facets": keys.facets(
            keys.compartment_facets(ancestors),
            [keys.facet("s", service), rtype and keys.facet("t", rtype), region and keys.facet("r", region),
             keys.facet("sev", severity), keys.facet("rule", finding["rule_id"]),
             cis.get("control") and keys.facet("cis", cis["control"]),
             cis.get("level") and keys.facet("lvl", cis["level"])]),
    }


def check_row(finding: dict, *, at_ms: int, run_id: str, evidence_ref: str | None = None) -> dict:
    return {"tid": finding["tid"], "rkey": finding["rkey"], "fid": finding["fid"], "at": at_ms, "run_id": run_id,
            "status": finding["status"], "state": finding["state"], "evidence_ref": evidence_ref}


class Findings:
    def __init__(self, db):
        self.db = db
        self.table = db.table("resource.finding")
        self.checks_table = db.table("resource.finding.check")
        self.resources_table = db.table("resource")

    def record(self, resource: dict, finding: dict, check: dict) -> bool:
        """Resource, finding and check in one atomic write. A repeated check (retried scan) is ignored."""
        return self.record_all(resource, [(finding, check)])

    def record_all(self, resource: dict, rows, *, resource_if_absent: bool = False, versions=None) -> bool:
        """One resource and any number of its (finding, check) pairs, in atomic batches on the resource's shard.
        resource_if_absent: write the resource only if it is missing (a stub must never replace a scanned row)."""
        parent = Put(self.resources_table, resource, if_absent=resource_if_absent, required=not resource_if_absent)
        pairs = []
        for finding, check in rows:
            if not resource["tid"] == finding["tid"] == check["tid"] or resource["rkey"] != finding["rkey"]:
                raise ValueError("A finding must be written with its own resource.")
            version = versions[finding["fid"]] if versions is not None else None
            pairs.append([Put(self.table, finding, if_absent=versions is not None and version is None,
                              match_version=version),
                          Put(self.checks_table, check, if_absent=True, required=versions is not None)])
        ok = True
        for start in range(0, max(len(pairs), 1), PAIRS_PER_BATCH):      # a finding and its check never split
            chunk = [op for pair in pairs[start:start + PAIRS_PER_BATCH] for op in pair]
            ok = self.db.write(([parent] if start == 0 else []) + chunk) and ok
        return ok

    def get(self, tid: str, fkey: str) -> dict | None:
        rule_id, resource_id, check = keys.split_finding_key(fkey)
        row, _ = self.db.get(self.table, {"tid": keys.tenant(tid), "rkey": keys.rkey(resource_id),
                                          "fid": keys.fid(rule_id, check)})
        return row if row and row["fkey"] == fkey else None

    def list(self, tid: str, *, status: str = "OPEN", rule: str | None = None, compartment: str | None = None,
             facets=(), severity: str | None = None, cursor=None, limit=50, confirmed_open=False, filters=(), category=False):
        """Pick the most selective index for the filters; the rest become predicates on typed columns.
        `compartment` matches one compartment exactly; pass a 'c:' facet for its whole subtree."""
        facets = list(facets)
        if rule:
            plan, equal = PLANS["rule"], {"rule_id": rule, "status": status}
        elif category:
            plan, equal = PLANS["category"], {"status": status}
        elif compartment:
            plan, equal = PLANS["compartment"], {"cmp_key": keys.short(compartment), "status": status}
        elif facets:
            plan, equal = PLANS["facet"], {"facet": facets.pop(0), "status": status}
        else:
            plan, equal = PLANS["status"], {"status": status}
        filters = list(filters) + [(f"t.facets[] =any $f{i}", {f"f{i}": tag}) for i, tag in enumerate(facets)]
        if confirmed_open and status == "OPEN":
            filters.append(("(t.state IS NULL OR (t.state != $err AND t.state != $missing AND t.state != $unchecked))",
                            {"err": "ERROR", "missing": "NOT_FOUND", "unchecked": "NOT_CHECKED"}))
        if rule and compartment:
            filters.append(("t.cmp_key = $cmp", {"cmp": keys.short(compartment)}))
        if severity:
            rank = keys.SEV_RANK.get(severity.upper())
            if rank is None:
                raise ValueError("Unknown severity.")
            filters.append(("t.sev_rank = $rank", {"rank": rank}))
        return page(self.db, self.table, plan, keys.tenant(tid), equal, filters=filters, cursor=cursor, limit=limit)

    def seen(self, tid: str, *, lower_ms: int, upper_ms: int, filters=(), cursor=None, limit=50, columns="*"):
        """Findings last seen in [lower_ms, upper_ms), newest first. `filters` are (clause, binds) on typed columns."""
        window = [("t.last_seen >= $lower AND t.last_seen < $upper", {"lower": lower_ms, "upper": upper_ms})]
        return page(self.db, self.table, PLANS["seen"], keys.tenant(tid), {}, filters=window + list(filters),
                    cursor=cursor, limit=limit, columns=columns)

    def latest_seen(self, tid: str, *, lower_ms: int, upper_ms: int) -> int | None:
        rows, _ = self.seen(tid, lower_ms=lower_ms, upper_ms=upper_ms, limit=1, columns="t.last_seen, t.rkey, t.fid")
        return rows[0]["last_seen"] if rows else None

    def checks(self, tid: str, fkey: str, *, before_ms: int | None = None, limit: int = 15) -> list[dict]:
        """Newest first, from one shard."""
        rule_id, resource_id, check = keys.split_finding_key(fkey)
        binds = {"tid": keys.tenant(tid), "rkey": keys.rkey(resource_id), "fid": keys.fid(rule_id, check)}
        where = "t.tid = $tid AND t.rkey = $rkey AND t.fid = $fid"
        if before_ms is not None:
            binds["before"], where = before_ms, where + " AND t.at < $before"
        return self.db.query(f"SELECT * FROM {self.checks_table} t WHERE {where} "
                             f"ORDER BY t.tid DESC, t.rkey DESC, t.fid DESC, t.at DESC "
                             f"LIMIT {max(1, min(int(limit), 100))}", binds)
