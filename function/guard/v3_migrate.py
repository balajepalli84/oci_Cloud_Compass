"""One-time copy of the legacy Compass data into the v3 tables (docs/DESIGN_V3.md, phase 5).

Every step is idempotent (changes, events and checks are written only if absent; findings and resources are
rewritten with the same values), so a stopped run is resumed by running it again. Order matters:

    1. changes     change and attribution records, oldest first per resource (the resource row ends at its latest
                   recorded configuration)
    2. activity    Audit / Events records
    3. resources   the latest configuration of every tracked resource (change-tracking state objects)
    4. findings    every current finding with its status periods and retained scan checks

The legacy stores are only read. `dry_run` counts what would be written and writes nothing.
"""
from __future__ import annotations

import logging
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import date

from .cis_rules.catalog import info as cis_info
from .db import keys, services
from .db.client import Put
from .db.findings import check_row, finding_row
from .db.resources import stub_row
from .v3_sink import MAX_SEGMENTS, UNCONFIRMED, V3Sink, ancestors

log = logging.getLogger("guard.v3.migrate")

STEPS = ("changes", "activity", "resources", "findings")
CHECK_TTL_DAYS = 90            # resource.finding.check keeps 90 days; older scan points are not copied
WORKERS = 8
DAY_MS = 86_400_000


class Migration:
    def __init__(self, sink: V3Sink, *, findings_store, history_store, tree, dry_run: bool = True,
                 progress=None, workers: int = WORKERS):
        self.sink, self.repos, self.tid = sink, sink.repos, sink.tid
        self.findings_store, self.history_store, self.tree = findings_store, history_store, tree
        self.dry_run, self.workers = dry_run, workers
        self.progress = progress if progress is not None else {}      # step -> last finished name (resume marker)
        self.stats: dict[str, Counter] = {step: Counter() for step in STEPS}

    # ---------------------------------------------------------------- driver
    def run(self, steps=STEPS, on_progress=None) -> dict:
        for step in [s for s in STEPS if s in steps]:
            t0 = time.time()
            getattr(self, step)(on_progress or (lambda: None))
            self.stats[step]["seconds"] = round(time.time() - t0)
            log.info("%s: %s", step, dict(self.stats[step]))
        return {step: dict(counts) for step, counts in self.stats.items() if step in steps}

    def _names(self, store, prefix: str, step: str, suffix: str = ".json") -> list[str]:
        after = self.progress.get(step) or ""
        return [n for n in store.list(prefix) if n.endswith(suffix) and n > after]

    def _batches(self, names: list[str], size: int = 200):
        for start in range(0, len(names), size):
            yield names[start:start + size]

    def _read(self, store, names):
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            return list(zip(names, pool.map(store.get_json, names)))

    # ---------------------------------------------------------------- 1. changes
    def changes(self, on_progress):
        stats, detected = self.stats["changes"], {}
        for batch in self._batches(self._names(self.history_store, "changes/", "changes")):
            for name, rec in self._read(self.history_store, batch):
                if not isinstance(rec, dict):
                    stats["unreadable"] += 1
                    continue
                if rec.get("kind") == "change":
                    detected[rec["change_id"]] = rec["detected_at"]
                    stats[rec["operation"].lower()] += 1
                    if not self.dry_run:
                        self.sink.changes(self.tree, [rec])
                elif rec.get("kind") == "attribution":
                    when = rec.get("change_detected_at") or detected.get(rec["change_id"]) or self._detected(name)
                    stats["attribution" if when else "attribution_orphaned"] += 1
                    if when and not self.dry_run:
                        self.sink.attributions([{**rec, "change_detected_at": when}])
            self._checkpoint("changes", batch[-1], on_progress)

    def _detected(self, attribution_name: str) -> str | None:
        """The change an attribution belongs to sits next to it: <seq>__<change_id>.json."""
        original = self.history_store.get_json(attribution_name.replace("__attribution.json", ".json"))
        return (original or {}).get("detected_at")

    # ---------------------------------------------------------------- 2. activity
    def activity(self, on_progress):
        stats = self.stats["activity"]
        names = [n for n in self._names(self.history_store, "activity/", "activity") if not n.endswith(".audit.json")]
        for batch in self._batches(names):
            records = [(n, r) for n, r in self._read(self.history_store, batch) if isinstance(r, dict)]
            stats["unreadable"] += len(batch) - len(records)
            stats["events"] += len(records)
            if not self.dry_run:
                with ThreadPoolExecutor(max_workers=self.workers) as pool:
                    added = list(pool.map(lambda item: self.sink.activity(self.tree, item[1]), records))
                stats["already_present"] += added.count(False)
            self._checkpoint("activity", batch[-1], on_progress)

    # ---------------------------------------------------------------- 3. resources
    def resources(self, on_progress):
        stats = self.stats["resources"]
        names = [n for n in self._names(self.findings_store, "config/", "resources") if "/comp=" in n]
        for batch in self._batches(names, 50):
            for name, state in self._read(self.findings_store, batch):
                items = [entry["item"] for entry in ((state or {}).get("items") or {}).values() if entry.get("item")]
                stats["resources"] += len(items)
                if items and not self.dry_run:
                    result = self.sink.scan(self.tree, items, [], "migration")
                    stats["unchanged"] += result["unchanged"]
            self._checkpoint("resources", batch[-1], on_progress)

    # ---------------------------------------------------------------- 4. findings
    def findings(self, on_progress):
        stats = self.stats["findings"]
        store = self.findings_store
        if not getattr(store, "current_findings_ready", False) or not hasattr(store, "iter_current_findings"):
            raise RuntimeError("The legacy findings store has no current-finding index (NOSQL_CURRENT_FINDINGS_READY). "
                               "Backfill it first with scripts/nosql_findings_backfill.py.")
        summaries = list(store.iter_current_findings(date.min.isoformat(), date.max.isoformat()))
        summaries.sort(key=lambda s: s["key"])
        after = self.progress.get("findings") or ""
        summaries = [s for s in summaries if s["key"] > after]
        for start in range(0, len(summaries), 100):
            batch = summaries[start:start + 100]
            with ThreadPoolExecutor(max_workers=self.workers) as pool:
                for status in pool.map(self._finding, batch):
                    stats[status] += 1
            self._checkpoint("findings", batch[-1]["key"], on_progress)

    def _finding(self, summary: dict) -> str:
        meta, key = summary["metadata"], summary["key"]
        rule_id, resource_id, check = keys.split_finding_key(key)
        segments = summary.get("segments") or []
        status = summary["status"]
        finding = {**meta, "key": key, "rule_id": rule_id, "resource_id": resource_id, "check": check,
                   "status": status, "state": status if status in UNCONFIRMED else None,
                   "first_seen": summary["firstSeen"], "lifecycle": summary.get("state"),
                   "run_id": segments[-1]["last_run"] if segments else None}
        if not meta.get("severity"):
            return "skipped_no_severity"
        if self.dry_run:
            return status.lower()
        tid, last = self.tid, keys.to_ms(summary["lastSeen"])
        row = finding_row(tid, finding, now_ms=last, service=services.of_type(meta.get("resource_type"), resource_id),
                          ancestors=ancestors(self.tree, meta.get("compartment_id")), cis=cis_info(rule_id),
                          segments=segments[-MAX_SEGMENTS:])
        parent = stub_row(tid, resource_id, keys.to_ms(summary["firstSeen"]), meta.get("compartment_id"))
        parent.update(name=meta.get("resource_name"), rtype=meta.get("resource_type"), region=meta.get("region"),
                      service=row["service"], compartment_path=meta.get("compartment_path"))
        newest = check_row(row, at_ms=row["last_seen"], run_id=row["last_run"] or "migration")
        self.repos.findings.record_all(parent, [(row, newest)], resource_if_absent=True)   # never replaces a resource
        self._checks(row, key)
        return status.lower()

    def _checks(self, row: dict, key: str) -> None:
        """Copy the scan points still inside the check table's retention, each with its remaining lifetime."""
        history = self.findings_store.current_finding_history(key) or {}
        now = int(time.time() * 1000)
        puts, latest = [], {}
        for run, point in sorted((history.get("points") or {}).items()):
            latest[keys.to_ms(point[0])] = (run, point)       # one check per instant (its key); the last run wins
        for at_ms, (run, (_, status, source, _)) in latest.items():
            remaining = CHECK_TTL_DAYS - (now - at_ms) // DAY_MS
            if remaining <= 0:
                continue
            shown = status if status in UNCONFIRMED else ("RESOLVED" if status == "RESOLVED" else "OPEN")
            check = {"tid": row["tid"], "rkey": row["rkey"], "fid": row["fid"], "at": at_ms, "run_id": run,
                     "status": "RESOLVED" if shown == "RESOLVED" else "OPEN",
                     "state": shown if shown in UNCONFIRMED else None, "evidence_ref": source}
            puts.append(Put(self.repos.findings.checks_table, check, if_absent=True, required=False,
                            ttl_days=int(remaining)))
        for start in range(0, len(puts), 50):
            self.repos.findings.db.write(puts[start:start + 50])

    # ---------------------------------------------------------------- tenant and progress
    def _checkpoint(self, step: str, name: str, on_progress) -> None:
        if not self.dry_run:
            self.progress[step] = name
            on_progress()


def register_tenant(db, tid: str, *, tenancy_ocid: str, name: str, home_region: str, regions) -> bool:
    """The tenant's parent row (written once; an existing row is kept)."""
    row = {"tid": keys.tenant(tid), "tenancy_ocid": tenancy_ocid, "name": name, "home_region": home_region,
           "regions": sorted(regions), "status": "ACTIVE", "retention": {}, "created": int(time.time() * 1000)}
    return db.write([Put(db.table("tenant"), row, if_absent=True, required=False)])
