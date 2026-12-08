"""Writes what the scanner and the event handler produce into the v3 tables (docs/DESIGN_V3.md, phase 3).

Turned on by V3_TABLE_PREFIX and V3_TENANT. Until cut-over the legacy objects stay the source of truth, so callers
treat a failure here as a reported error, never as a failed scan.

    scan(...)          resources collected by a worker job, and the findings it observed (new, open, resolved, unconfirmed)
    changes(...)       configuration change records from ChangeRecorder
    attributions(...)  later Audit attribution of earlier changes
    activity(...)      one Audit / Events record
"""
from __future__ import annotations

import json
import logging
import os
import time
from collections import defaultdict

from .cis_rules.catalog import info as cis_info
from .db import connect, keys, repos as build_repos, services
from .db.changes import change_row
from .db.findings import PAIRS_PER_BATCH, check_row, finding_row
from .db.resources import resource_row, stub_row
from .history_shape import compact_change

log = logging.getLogger("guard.v3")

REFRESH_MS = 24 * 3600 * 1000      # an unchanged resource row is rewritten at most daily (keeps last_seen useful)
MAX_JSON_BYTES = 256 * 1024        # rows are capped at 512 KB; larger configs and diffs keep a marker instead
UNCONFIRMED = {"ERROR", "NOT_FOUND", "NOT_CHECKED"}
ATTRIBUTED = ("changed_at", "actor", "time_source", "audit_events")   # what an attribution sets (viewer.aggregate_changes)
MAX_SEGMENTS = 60                  # status periods kept on a finding (the viewer's open/resolved bar)


def now_ms() -> int:
    return int(time.time() * 1000)


def ancestors(tree, compartment_id: str | None) -> list[str]:
    """The compartment and its parents up to the root."""
    out: list[str] = []
    while compartment_id and compartment_id not in out:
        out.append(compartment_id)
        node = tree.by_id.get(compartment_id) if tree is not None else None
        compartment_id = node.parent_id if node else None
    return out


def display_status(finding: dict) -> str:
    """OPEN, RESOLVED, or the reason a finding could not be confirmed (the legacy viewer's statuses)."""
    status = finding.get("status")
    return status if status in UNCONFIRMED or status == "RESOLVED" else "OPEN"


def extend_segments(segments, *, at: str, run_id: str, status: str, source: str | None) -> list[dict]:
    """Add one scan to a finding's status periods. A retried run is not counted twice."""
    out = [dict(s) for s in segments or []]
    last = out[-1] if out else None
    if last and last["last_run"] == run_id:
        return out
    if last and last["status"] == status:
        last.update(to=at, last_run=run_id, runs=last["runs"] + 1)
    else:
        out.append({"from": at, "to": at, "first_run": run_id, "last_run": run_id, "status": status, "runs": 1,
                    "source": source})
    return out[-MAX_SEGMENTS:]


def ordered_segments(repo, pk, segments, at, run_id, status, source):
    """Merge a late observation. Read individual checks only to split an existing period."""
    stamp = (keys.to_ms(at), run_id)
    if not segments or stamp >= (keys.to_ms(segments[-1]["to"]), segments[-1]["last_run"]):
        return extend_segments(segments, at=at, run_id=run_id, status=status, source=source)
    point = extend_segments([], at=at, run_id=run_id, status=status, source=source)[0]
    periods = []
    for segment in segments:
        first, last = (keys.to_ms(segment["from"]), segment["first_run"]), (keys.to_ms(segment["to"]), segment["last_run"])
        if not first < stamp < last:
            periods.append(segment)
            continue
        if status == segment["status"]:
            return [{**s, "runs": s["runs"] + 1} if s is segment else s for s in segments]
        sql = (f"SELECT * FROM {repo.checks_table} t WHERE t.tid=$tid AND t.rkey=$rkey AND t.fid=$fid "
               "AND t.at >= $lo AND t.at <= $hi")
        checks = repo.db.query(sql, {**pk, "lo": first[0], "hi": last[0]})
        points = {segment["first_run"]: (segment["from"], segment.get("source")),
                  segment["last_run"]: (segment["to"], segment.get("source"))}
        from datetime import datetime, timezone
        for check in checks:
            if first <= (check["at"], check["run_id"]) <= last:
                when = datetime.fromtimestamp(check["at"]/1000, timezone.utc).isoformat(timespec="milliseconds")
                points.setdefault(check["run_id"], (when, check.get("evidence_ref")))
        if len(points) != segment["runs"]:
            # Pre-upgrade compact history or expired checks cannot be split exactly.
            # Keep the original period and retain the late observation in the check table.
            return segments
        for run, (when, ref) in points.items():
            periods.extend(extend_segments([], at=when, run_id=run, status=segment["status"], source=ref))
    periods.append(point)
    merged = []
    for segment in sorted(periods, key=lambda s: (keys.to_ms(s["from"]), s["first_run"])):
        if merged and merged[-1]["status"] == segment["status"]:
            merged[-1].update(to=segment["to"], last_run=segment["last_run"], runs=merged[-1]["runs"] + segment["runs"])
        else:
            merged.append(dict(segment))
    return merged[-MAX_SEGMENTS:]


def _fit(value, what: str):
    if len(json.dumps(value, default=str)) <= MAX_JSON_BYTES:
        return value
    return {"truncated": True, "note": f"{what} larger than {MAX_JSON_BYTES // 1024} KB; see the legacy record"}


class V3Sink:
    def __init__(self, repos, tid: str, clock=now_ms):
        self.repos, self.tid, self.clock = repos, keys.tenant(tid), clock

    @classmethod
    def from_env(cls, env=os.environ) -> "V3Sink | None":
        prefix, tid = env.get("V3_TABLE_PREFIX"), env.get("V3_TENANT")
        if not (prefix and tid):
            return None
        db = connect(prefix, region=env.get("V3_REGION") or env.get("OCI_RESOURCE_PRINCIPAL_REGION"),
                     compartment=env.get("DATA_COMPARTMENT"), timeout_ms=30_000)
        if env.get("COMPASS_PAGE_PREFIX"):
            from .db.page_stores import PageStores
            db.pages = PageStores(db,env["COMPASS_PAGE_PREFIX"])
        return cls(build_repos(db), tid)

    # ---------------------------------------------------------------- resources and findings
    def _resource(self, tree, res: dict, now: int) -> tuple[dict, bool]:
        """(row, needs_write). An unchanged row seen within REFRESH_MS is not rewritten."""
        previous = self.repos.resources.get(self.tid, res["id"])
        rtype = res.get("resource_type")
        row = resource_row(self.tid, res, rtype=rtype, service=services.of_type(rtype, res["id"]), now_ms=now,
                           ancestors=ancestors(tree, res.get("compartment_id")), previous=previous)
        row["config"] = _fit(row["config"], "configuration")
        stale = (previous is None or previous.get("config_hash") != row["config_hash"] or previous.get("deleted_at")
                 or now - (previous.get("last_seen") or 0) >= REFRESH_MS)
        return row, bool(stale)

    def _finding(self, tree, finding: dict, run_id: str, now: int, source: str | None = None,
                 lifecycle: str | None = None):
        status = display_status(finding)
        state = status if status in UNCONFIRMED else finding.get("state")
        rtype = finding.get("resource_type")
        repo = self.repos.findings
        pk = {"tid": self.tid, "rkey": keys.rkey(finding["resource_id"]), "fid": keys.fid(finding["rule_id"], finding.get("check"))}
        previous, version = repo.db.get(repo.table, pk)
        from .viewer import run_time
        at = (finding.get("checked_at") or finding.get("observed_at") or finding.get("resolved_at")
              or run_time(run_id) or finding.get("first_seen") or keys.from_ms(now))
        at_ms = keys.to_ms(at)                     # the time the scan looked, as the legacy history records it
        check_at = at_ms
        # The existing schema keys checks by millisecond. Resolve ties on this finding only.
        if previous and at_ms <= previous["last_seen"] + 1000:
            while True:
                existing, _ = repo.db.get(repo.checks_table, {**pk, "at": check_at})
                if not existing:
                    break
                if existing["run_id"] == run_id and existing["status"] == ("RESOLVED" if status == "RESOLVED" else "OPEN") and existing.get("state") == state:
                    return None
                check_at += 1
        history = (previous or {}).get("segments") or []
        segments = ordered_segments(repo, pk, history, at, run_id, status, source)
        row = finding_row(self.tid, {**finding, "state": state, "run_id": run_id, "lifecycle": lifecycle or (finding.get("resource") or {}).get("lifecycle_state")}, now_ms=at_ms,
                          service=services.of_type(rtype, finding["resource_id"]), previous=previous,
                          ancestors=ancestors(tree, finding.get("compartment_id")), cis=cis_info(finding["rule_id"]),
                          segments=segments)
        row["summary"] = _fit(row["summary"], "finding details")
        check = check_row(row, at_ms=check_at, run_id=run_id, evidence_ref=source)
        if previous:
            first = min(row["first_seen"], at_ms, previous["first_seen"])
            if (at_ms, run_id) < (previous["last_seen"], previous.get("last_run") or ""):
                row = {**previous, "segments": segments}
            row["first_seen"] = first
        return row, check, version

    def _record(self, tree, resource, found, run_id, now, source, lifecycle=None, stub=False):
        repo = self.repos.findings
        for start in range(0, len(found), PAIRS_PER_BATCH):
            chunk = found[start:start + PAIRS_PER_BATCH]
            for attempt in range(8):
                prepared = [self._finding(tree, f, run_id, now, source, lifecycle) for f in chunk]
                pairs = [entry[:2] for entry in prepared if entry]
                versions = {entry[0]["fid"]: entry[2] for entry in prepared if entry}
                if not pairs or repo.record_all(resource, pairs, resource_if_absent=stub, versions=versions):
                    break
                time.sleep(min(0.005 * 2**attempt, 0.2))
            else:
                raise TimeoutError("Concurrent finding writes exceeded the retry budget")

    def scan(self, tree, resources: list[dict], observations: list[dict], run_id: str, source: str | None = None,
             inventory_ref: str | None = None) -> dict:
        """`source` is the legacy findings object of this job: the evidence the viewer opens for a check."""
        now = self.clock()
        by_resource: dict[str, list[dict]] = defaultdict(list)
        for finding in observations:
            by_resource[finding["resource_id"]].append(finding)
        stats = {"resources": 0, "findings": 0, "unchanged": 0}
        for res in resources:
            row, stale = self._resource(tree, res, now)
            if inventory_ref and row["config"].get("truncated") is True:
                row["config_ref"] = inventory_ref
                row["config"]["note"] = "Full configuration is in config_ref, keyed by resource OCID."
            found = by_resource.pop(res["id"], [])
            if found:
                self._record(tree, row, found, run_id, now, source, res.get("lifecycle_state"))
            elif stale:
                self.repos.resources.put(row)
            else:
                stats["unchanged"] += 1
                continue
            stats["resources"] += 1
            stats["findings"] += len(found)
        for resource_id, found in by_resource.items():       # scan checks and resources not collected by this job
            stub = stub_row(self.tid, resource_id, now, found[0].get("compartment_id"))
            stub.update(name=found[0].get("resource_name"), rtype=found[0].get("resource_type"),
                        service=services.of_type(found[0].get("resource_type"), resource_id))
            self._record(tree, stub, found, run_id, now, source, stub=True)
            stats["findings"] += len(found)
        return stats

    # ---------------------------------------------------------------- changes
    def changes(self, tree, records: list[dict], archive=None) -> int:
        written = 0
        now = self.clock()
        for rec in records:
            if rec.get("operation") not in ("CREATED", "CHANGED", "DELETED"):
                continue
            meta = rec["resource"]
            config = rec.get("config") or rec.get("last_config") or dict(meta)
            row, _ = self._resource(tree, {**config, "resource_type": meta.get("resource_type")}, now)
            if rec["operation"] == "DELETED":
                row.update(deleted_at=keys.to_ms(rec["detected_at"]), lifecycle="DELETED")
            diff = rec.get("diff") or []
            change = change_row(row, op=rec["operation"], paths={d["path"] for d in diff if d.get("path")},
                                diff=_fit(diff, "change"), run_id=rec.get("run_id"),
                                changed_ms=keys.to_ms(rec["changed_at"]), detected_ms=keys.to_ms(rec["detected_at"]),
                                change_id=rec["change_id"], seq=rec.get("seq"), actor=rec.get("actor"),
                                time_source=rec.get("time_source") or "scan")
            legacy = {k: v for k, v in rec.items() if k != "_key"}
            change["record"] = _fit(compact_change(legacy, include_policy_statements=True), "change")
            if archive:
                path, _ = archive.record_parts("changes", rec.get("detected_at") or rec["changed_at"], legacy)
                ref = archive.prefix + path + ".gz"
                change["diff_ref"] = ref
                if row["config"].get("truncated") is True:
                    row["config_ref"] = ref
            written += bool(self.repos.changes.record(row, change))
        return written

    def attributions(self, addenda: list[dict]) -> int:
        return sum(bool(self.repos.changes.attribute(
            self.tid, a["resource"]["id"], detected_ms=keys.to_ms(a["change_detected_at"]), change_id=a["change_id"],
            actor=a.get("actor"), changed_ms=keys.to_ms(a["changed_at"]),
            record_fields={k: a.get(k) for k in ATTRIBUTED}))
            for a in addenda if a.get("kind") == "attribution" and a.get("change_detected_at"))

    # ---------------------------------------------------------------- activity
    def activity(self, tree, record: dict) -> bool:
        resource = record.get("resource") or {}
        return self.repos.activity.add(self.tid, record,
                                       service=services.of_event(record.get("event_name"), resource.get("id")),
                                       ancestors=ancestors(tree, resource.get("compartment_id")))


def guarded(summary: dict, what: str, fn, *args):
    """Run a sink call; record a failure in `summary` instead of raising (dual-write phase)."""
    try:
        result = fn(*args)
        summary.setdefault("v3", {})[what] = result
        return result
    except Exception as e:  # noqa: BLE001 - the legacy write already succeeded
        log.exception("v3 %s write failed", what)
        summary.setdefault("v3", {})[f"{what}_error"] = f"{type(e).__name__}: {str(e)[:300]}"
        return None
