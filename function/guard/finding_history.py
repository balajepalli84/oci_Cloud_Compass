"""Build finding observations and aggregate historical status intervals."""
from __future__ import annotations

import threading
from datetime import datetime, timezone
from functools import lru_cache

from .changes import parse_ts


META = ("rule_id", "rule_name", "severity", "resource_type", "resource_id", "resource_name", "region",
        "compartment_path", "compartment_id", "message")


def _observation_fields(row):
    run = row.get("run_id") or ""
    raw_status = row.get("status")
    evidence = row.get("scan_evidence") or row.get("resolution_evidence")
    status = {"resource_not_collected": "NOT_FOUND", "outside_rule_scope": "NOT_CHECKED"}.get(
        (evidence or {}).get("result"), raw_status if raw_status in ("RESOLVED", "ERROR", "NOT_FOUND", "NOT_CHECKED") else "OPEN")
    at = row.get("checked_at") or row.get("observed_at") or row.get("resolved_at") or run_time(run) or row.get("first_seen")
    return run, status, at, evidence


def _finding_observation(row, source):
    run, status, at, evidence = _observation_fields(row)
    resolved = status == "RESOLVED"
    meta = {k: row.get(k) for k in META}
    observed = (evidence or {}).get("configuration") if evidence else row.get("resource")
    meta["state"] = (observed or {}).get("lifecycle_state")
    if row.get("remediation"):
        meta["remediation"] = row["remediation"]
    return {"key": row["key"], "run": run, "at": at, "checked_at": row.get("checked_at"), "resolved": resolved, "status": status,
            "first": row.get("first_seen"), "meta": meta, "source": source,
            "has_evidence": bool(evidence or row.get("resource"))}


@lru_cache(maxsize=2048)
def run_time(run_id: str) -> str | None:
    try:
        d = datetime.strptime((run_id or "")[:16], "%Y%m%dT%H%M%SZ")
    except ValueError:
        return None
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


class FindingAgg:
    """Reduces scan rows to one small entry per finding as files are read, so memory stays flat no matter how
    many scans there are (the full rows carry a resource snapshot each and are never kept)."""

    def __init__(self):
        self.d: dict[str, dict] = {}
        self.remediation: dict[str, str] = {}
        self.lock = threading.Lock()

    def add_all(self, rows: list[dict]) -> None:
        with self.lock:
            for r in rows:
                self._add(r)

    def _add(self, r: dict) -> None:
        key = r.get("key")
        if not key:
            return
        run, status, at, _ = _observation_fields(r)
        e = self.d.setdefault(key, {"ev": [], "msg": None, "msg_run": "", "any": None, "any_run": ""})
        e["ev"].append((run, status, at, r.get("resolved_at"), r.get("first_seen")))
        meta = {k: r.get(k) for k in META}
        meta["state"] = (r.get("resource") or {}).get("lifecycle_state")      # the resource's state at that scan
        if run >= e["any_run"]:
            e["any"], e["any_run"] = meta, run
        if r.get("message") and run >= e["msg_run"]:
            e["msg"], e["msg_run"] = meta, run
        if r.get("remediation") and r.get("rule_id") and r["rule_id"] not in self.remediation:
            self.remediation[r["rule_id"]] = r["remediation"]

    def result(self) -> list[dict]:
        out = []
        for key, e in self.d.items():
            evs = sorted(e["ev"], key=lambda x: (parse_ts(x[2]) or datetime.min.replace(tzinfo=timezone.utc), x[0]))
            meta = e["msg"] or e["any"]
            segs: list[dict] = []
            for run, st, t, _res, _first in evs:
                if segs and segs[-1]["status"] == st:
                    segs[-1]["to"], segs[-1]["runs"] = t, segs[-1]["runs"] + 1
                else:
                    segs.append({"status": st, "from": t, "to": t, "runs": 1, "first_run": run})
            last = evs[-1]
            resolved = last[1] == "RESOLVED"
            first_seen = sorted(x[4] for x in evs if x[4])
            out.append({**meta, "key": key, "status": last[1],
                        "firstSeen": first_seen[0] if first_seen else evs[0][2], "lastSeen": evs[-1][2],
                        "resolvedAt": (last[3] or last[2]) if resolved else None, "segments": segs})
        return out


def aggregate_findings(rows: list[dict]) -> list[dict]:
    agg = FindingAgg()
    agg.add_all(rows)
    return agg.result()
