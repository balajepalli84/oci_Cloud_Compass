"""Serves the viewer and Admin from the v3 tables with the legacy response shapes (docs/DESIGN_V3.md, phase 4).

Turned on by V3_READ=true (plus V3_TABLE_PREFIX and V3_TENANT). viewer.py is unchanged apart from one hook:

    V3FindingStore   the "current findings" interface viewer.py already calls on its data store
                     (current_finding, current_findings_page, search_current_findings, ...), read from v3.
                     Everything else (snapshots, settings, legacy objects, evidence files) goes to the legacy store.
    V3Reader.history changes and Activity pages, from the records the sink stored with each row.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone

from .db import connect, keys, repos as build_repos
from .v3_sink import UNCONFIRMED

DAY_MS = 86_400_000
INVENTORY_FILTER = "t.rule_id != 'HRA-1.1' AND t.rule_id != 'HRA-1.2' AND t.rule_id != 'PA-1.1' AND t.rule_id != 'PA-1.2'"
CHECK_POINTS = 100          # scan checks read for one finding's timeline (the viewer shows 15 per page)


def _day_ms(day) -> int:
    return keys.to_ms(f"{str(day)[:10]}T00:00:00+00:00")


def to_current(row: dict) -> dict:
    """A v3 finding row as the legacy current-finding summary (guard.current_findings.summarize)."""
    summary = row.get("summary") or {}
    _, resource_id, _ = keys.split_finding_key(row["fkey"])
    status = row["state"] if row.get("state") in UNCONFIRMED else row["status"]
    rtype = row.get("rtype") or summary.get("resource_type")
    details = summary.get("details") or {}
    scan_details = details if isinstance(details, dict) and str(rtype).startswith("plugin:") else {}
    reported_type = scan_details.get("resource_type")
    lifecycle = summary.get("lifecycle") or scan_details.get("lifecycle_state")
    meta = {"rule_id": row["rule_id"], "rule_name": summary.get("rule_name"), "severity": row["severity"],
            "resource_type": reported_type if isinstance(reported_type, str) and reported_type else rtype, "resource_id": resource_id,
            "resource_name": summary.get("resource_name"), "region": row.get("region") or summary.get("region"),
            "compartment_path": summary.get("compartment_path"), "compartment_id": summary.get("compartment_id"),
            "message": row.get("message"), "state": lifecycle,
            "cis_control": row.get("cis_control"), "cis_level": row.get("cis_level")}
    if row["rule_id"].startswith("NIST-") and details:
        meta["details"] = details
    if summary.get("remediation"):
        meta["remediation"] = summary["remediation"]
    return {"key": row["fkey"], "metadata": meta, "firstSeen": keys.from_ms(row.get("first_seen")),
            "lastSeen": keys.from_ms(row.get("last_seen")),
            "resolvedAt": keys.from_ms(row.get("resolved_at")) if status == "RESOLVED" else None,
            "status": status, "state": meta["state"], "segments": row.get("segments") or []}


class V3FindingStore:
    status_search_ready = True
    current_findings_ready = True

    def __init__(self, legacy, repos, tid: str):
        self._legacy, self._repos, self._tid = legacy, repos, keys.tenant(tid)

    def __getattr__(self, name):
        return getattr(self._legacy, name)

    def with_write_audit(self, saved):
        return V3FindingStore(self._legacy.with_write_audit(saved), self._repos, self._tid)

    def current_finding(self, key):
        row = self._repos.findings.get(self._tid, key)
        return to_current(row) if row else None

    def current_finding_history(self, key):
        """{points: {run: [at, status, evidence source, lifecycle]}, checkTimes} as viewer.finding_checks reads it."""
        if self._repos.findings.get(self._tid, key) is None:
            return None
        points, times = {}, {}
        for check in self._repos.findings.checks(self._tid, key, limit=CHECK_POINTS):
            at = keys.from_ms(check["at"])
            status = check["state"] if check.get("state") in UNCONFIRMED else check["status"]
            points[check["run_id"] or at] = [at, status, check.get("evidence_ref"), None]
            times[check["run_id"] or at] = at
        return {"key": key, "points": points, "checkTimes": times}

    def finding_check_page(self, key, before):
        if before and (not before.isascii() or not before.isdecimal() or len(before) > 16):
            raise ValueError("Invalid finding check cursor.")
        rows = self._repos.findings.checks(self._tid, key, before_ms=int(before) if before else None, limit=16)
        checks = [{"run": row["run_id"], "at": keys.from_ms(row["at"]), "time_kind": "checked",
                   "source": row.get("evidence_ref"),
                   "status": row["state"] if row.get("state") in UNCONFIRMED else row["status"]} for row in rows[:15]]
        # Keep the exact latest observation available even when its shard snapshot has expired.
        if checks and key.startswith("NIST-"):
            current = self._repos.findings.get(self._tid, key)
            for check in checks:
                if (current and check["status"] == "OPEN" and check["run"] == current.get("last_run")
                        and check["at"] == keys.from_ms(current.get("last_seen"))):
                    summary = current.get("summary") or {}
                    check["observation"] = {"message": current.get("message"), "observed": summary.get("details") or {}}
        return {"checks": checks, "next": str(rows[14]["at"]) if len(rows) > 15 else None}

    def _window(self, lower, upper, filters=(), cursor=None, limit=150):
        rows, nxt = self._repos.findings.seen(self._tid, lower_ms=_day_ms(lower), upper_ms=_day_ms(upper) + DAY_MS,
                                              filters=[(INVENTORY_FILTER, {}), *filters], cursor=cursor or None, limit=limit)
        return [to_current(r) for r in rows], nxt

    def resource_findings(self, resource_id, after=""):
        repo = self._repos.findings
        rows = repo.db.query_with_auth_retry(
            f"SELECT * FROM {repo.table} t WHERE t.tid = $tid AND t.rkey = $rid "
            f"AND t.fid > $after AND {INVENTORY_FILTER} ORDER BY t.tid, t.rkey, t.fid LIMIT 51",
            {"tid": self._tid, "rid": keys.rkey(resource_id), "after": after})
        return [to_current(row) for row in rows[:50]
                if keys.split_finding_key(row["fkey"])[1] == resource_id], rows[49]["fid"] if len(rows) > 50 else None

    def iter_current_findings(self, lower, upper):
        cursor = None
        while True:
            rows, cursor = self._window(lower, upper, cursor=cursor, limit=200)
            yield from rows
            if not cursor:
                return

    def open_overview_rows(self, day):
        """Read the small dashboard projection in a single query with native database continuation."""
        table = self._repos.findings.table
        sql = (f"SELECT t.fkey, t.first_seen, t.last_seen, t.rule_id, t.severity, t.rtype, t.region, "
               "t.summary.rule_name AS rule_name, t.summary.resource_name AS resource_name, "
               "t.summary.resource_type AS summary_type, t.summary.region AS summary_region, "
               "t.summary.compartment_path AS compartment_path, t.summary.lifecycle AS lifecycle "
               f"FROM {table} t WHERE t.tid = $tid AND t.status = 'OPEN' AND t.last_seen < $upper "
               "AND (t.state IS NULL OR (t.state != 'ERROR' AND t.state != 'NOT_FOUND' AND t.state != 'NOT_CHECKED'))")
        rows = self._repos.findings.db.query(sql, {"tid": self._tid, "upper": _day_ms(day) + DAY_MS})
        return [{"key": r["fkey"], "status": "OPEN", "state": r.get("lifecycle"),
                 "firstSeen": keys.from_ms(r["first_seen"]), "lastSeen": keys.from_ms(r["last_seen"]),
                 "rule_id": r["rule_id"], "rule_name": r.get("rule_name"), "severity": r["severity"],
                 "resource_id": keys.split_finding_key(r["fkey"])[1], "resource_name": r.get("resource_name"),
                 "resource_type": r.get("rtype") or r.get("summary_type"), "region": r.get("region") or r.get("summary_region"),
                 "compartment_path": r.get("compartment_path")} for r in rows]

    def current_findings_page(self, day, page, limit):
        return self._window(day, day, cursor=page, limit=limit)

    def latest_finding_day(self, lower, upper):
        rows, _ = self._repos.findings.seen(self._tid, lower_ms=_day_ms(lower), upper_ms=_day_ms(upper)+DAY_MS, filters=[(INVENTORY_FILTER, {})], limit=1, columns="t.last_seen, t.rkey, t.fid")
        ms = rows[0]["last_seen"] if rows else None
        return datetime.fromtimestamp(ms / 1000, timezone.utc).date().isoformat() if ms else None

    def search_current_findings(self, lower, upper, compartment, terms, page, limit, view=None, disabled_rules=(), category_rules=()):
        """Same matching as the legacy store: every term must appear in the finding's text, or name one of the
        rules / resources the viewer resolved it to (descriptions, owners, tickets)."""
        filters = []
        if compartment and compartment != "root":
            filters.append(("contains(lower(t.summary.compartment_path), $cmp)", {"cmp": compartment}))
        for i, (term, rule_ids, resource_ids) in enumerate(terms):
            binds = {f"t{i}": term.lower()}
            text = [f"contains(lower({column}), $t{i})" for column in (
                "t.fkey", "t.message", "t.summary.rule_name", "t.summary.resource_name", "t.summary.compartment_path",
                "t.severity", "t.rtype", "t.region")]
            for j, value in enumerate(rule_ids):
                binds[f"r{i}_{j}"] = value
                text.append(f"t.rule_id = $r{i}_{j}")
            for j, value in enumerate(resource_ids):
                binds[f"o{i}_{j}"] = value
                text.append(f"t.summary.resource_id = $o{i}_{j}")
            filters.append((f"({' OR '.join(text)})", binds))
        single_rule = category_rules[0] if len(category_rules) == 1 and view in ("OPEN", "DISABLED", "RESOLVED") else None
        if category_rules and not single_rule:
            bound = {f"cat{i}": rid for i, rid in enumerate(sorted(category_rules))}
            filters.append(("t.rule_id IN (" + ", ".join(f"${k}" for k in bound) + ")", bound))
        if disabled_rules:
            bound = {f"disabled{i}": rid for i, rid in enumerate(sorted(disabled_rules))}
            comparison = "=" if view == "DISABLED" else "!="
            conjunction = " OR " if view == "DISABLED" else " AND "
            filters.append(("(" + conjunction.join(f"t.rule_id {comparison} ${k}" for k in bound) + ")", bound))
        if view in ("OPEN", "DISABLED", "RESOLVED"):
            filters.extend([(INVENTORY_FILTER, {}),
                            ("t.last_seen >= $lower AND t.last_seen < $upper",
                             {"lower": _day_ms(lower), "upper": _day_ms(upper) + DAY_MS})])
            rows, cursor = self._repos.findings.list(self._tid, status="OPEN" if view == "DISABLED" else view, filters=filters,
                                                    confirmed_open=True, rule=single_rule, category=bool(category_rules), cursor=page or None, limit=limit)
            return [to_current(row) for row in rows], cursor
        return self._window(lower, upper, filters=filters, cursor=page, limit=limit)


class V3Reader:
    def __init__(self, repos, tid: str):
        self.repos, self.tid = repos, keys.tenant(tid)

    @classmethod
    def from_env(cls, env) -> "V3Reader | None":
        prefix, tid = env.get("V3_TABLE_PREFIX"), env.get("V3_TENANT")
        if env.get("V3_READ", "").lower() != "true" or not (prefix and tid):
            return None
        db = connect(prefix, region=env.get("V3_REGION") or env.get("OCI_RESOURCE_PRINCIPAL_REGION"),
                     compartment=env.get("DATA_COMPARTMENT"))
        repos = build_repos(db)
        if env.get("COMPASS_PAGE_READ") == "true":
            from .db.page_stores import PageStores
            pages = PageStores(db,env["COMPASS_PAGE_PREFIX"])
            for repo in (repos.findings,repos.activity,repos.changes):
                repo.table = pages.tables[repo.table][0]
        return cls(repos, tid)

    def finding_store(self, legacy) -> V3FindingStore:
        return V3FindingStore(legacy, self.repos, self.tid)

    def history(self, part: str, days: int | None, cursor: int, limit: int, after: str, compact,
                by="time", value=None, bounds=None) -> dict:
        """One page of changes or Activity, newest first; `compact(record)` gives the row the viewer returns."""
        t0 = time.perf_counter()
        if after and not after.startswith("v3:"):
            raise ValueError("Invalid history cursor.")
        timeline = self.repos.activity if part == "activity" else self.repos.changes
        # Both bounds participate in the database cursor signature. Reuse the
        # original instant even if a later page lands on another function.
        until = bounds[1] if bounds else int(time.time() * 1000)
        token = None
        if after:
            stamp, separator, token = after[3:].partition(":")
            if not separator or not token or not stamp.isascii() or not stamp.isdecimal() or len(stamp) > 15:
                raise ValueError("Invalid history cursor.")
            if bounds and int(stamp) != bounds[1]:
                raise ValueError("History cursor does not match the end time.")
            until = int(stamp)
        since = bounds[0] if bounds else until - days * DAY_MS if days else None
        if by not in timeline.plans or by == "facet" or (by != "time" and not value) or len(value or "") > 512:
            raise ValueError("Invalid history filter.")
        change_window = (since, until) if bounds and part == "changes" else None
        rows, nxt = timeline.list(self.tid, by=by, value=value, since_ms=None if change_window else since,
                                  until_ms=None if change_window else until, cursor=token,
                                  limit=min(limit, 200), change_window=change_window)
        out = [compact(r["record"]) for r in rows if isinstance(r.get("record"), dict)]
        loaded = cursor + len(rows)
        return {"part": part, "rows": out, "next": loaded if nxt else None, "after": f"v3:{until}:{nxt}" if nxt else None,
                "total": None if nxt else loaded, "ms": round((time.perf_counter() - t0) * 1000)}


def attach(svc, env) -> None:
    """Point a viewer, Admin or orchestrator service at the v3 tables when V3_READ is on."""
    reader = V3Reader.from_env(env)
    if reader is not None:
        svc.store = reader.finding_store(svc.store)
        svc.v3_reader = reader


__all__ = ["V3FindingStore", "V3Reader", "attach", "to_current"]
