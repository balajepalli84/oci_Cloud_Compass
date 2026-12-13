"""Read-only HTTP API and single-page viewer served through API Gateway (FN_ROLE=api).

    GET <gateway>/viewer/            the viewer page (built from ui/, shipped inside the code archive)
    GET <gateway>/viewer/api/data    findings history and configuration changes as JSON
    GET <gateway>/viewer/api/health  liveness

The function only reads the findings and history buckets (resource principal). Findings are
aggregated here (one entry per finding with its open/resolved periods) so the browser never has to
download every scan's files, and the aggregation is streamed so memory stays flat.
"""
from __future__ import annotations

import base64
import json
import os
import logging
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .activity import identity_values, network_rule_field, summarize_network_rule_change
from .changes import audit_field_diff, parse_ts
from .compartments import CompartmentNames
from .history_shape import MAX_VALUE_CHARS, compact_change as _compact_change, trim as _trim  # noqa: F401
from oci.exceptions import ServiceError

log = logging.getLogger("guard.viewer")
CACHE_SECONDS = 120
MAX_BYTES = 5_000_000          # Functions responses are limited to ~6 MB
FINDINGS_PAGE_BYTES = 3_000_000
_cache: dict = {}
_compartment_cache: dict = {}

META = ("rule_id", "rule_name", "severity", "resource_type", "resource_id", "resource_name", "region",
        "compartment_path", "compartment_id", "message")
FINDINGS_OBJECT = re.compile(r"findings/dt=(\d{4}-\d\d-\d\d)/[^\s?&#]{1,600}\.jsonl")


def _finding_observation(row, source):
    run = row.get("run_id") or ""
    raw_status = row.get("status")
    evidence = row.get("scan_evidence") or row.get("resolution_evidence")
    status = {"resource_not_collected": "NOT_FOUND", "outside_rule_scope": "NOT_CHECKED"}.get(
        (evidence or {}).get("result"), raw_status if raw_status in ("RESOLVED", "ERROR", "NOT_FOUND", "NOT_CHECKED") else "OPEN")
    resolved = status == "RESOLVED"
    at = row.get("checked_at") or row.get("observed_at") or row.get("resolved_at") or run_time(run) or row.get("first_seen")
    meta = {k: row.get(k) for k in META}
    observed = (evidence or {}).get("configuration") if evidence else row.get("resource")
    meta["state"] = (observed or {}).get("lifecycle_state")
    if row.get("remediation"):
        meta["remediation"] = row["remediation"]
    return {"key": row["key"], "run": run, "at": at, "checked_at": row.get("checked_at"), "resolved": resolved, "status": status,
            "first": row.get("first_seen"), "meta": meta, "source": source,
            "has_evidence": bool(evidence or row.get("resource"))}


def findings_history_page(svc, days, anchor, after="", offset=None):
    """Read the newest files first, with a cursor that resumes within a large file."""
    t0 = time.monotonic()
    today = datetime.now(timezone.utc).date()
    anchor = date.fromisoformat(anchor) if anchor else today
    lower = anchor - timedelta(days=days - 1) if days else date.min
    if anchor > today or (not after and offset is not None) or (offset is not None and offset < 0):
        raise ValueError("Invalid findings history cursor.")
    match = FINDINGS_OBJECT.fullmatch(after) if after else None
    ceiling = date.fromisoformat(match[1]) if match else anchor
    if (after and not match) or not lower <= ceiling <= anchor:
        raise ValueError("Invalid findings history cursor.")
    observations, size, next_cursor = [], 0, None
    limit = 64 if after else 24
    names = []
    if getattr(svc.store, "findings_days", None):
        limit = 16 if after else 4
    prefixes = _finding_days(svc.store, lower, ceiling)
    for index, prefix in enumerate(prefixes):
        for name in reversed(_finding_day_names(svc.store, prefix)):
            if not after or name < after or (name == after and offset is not None):
                names.append(name)
            if len(names) > limit:
                break
        if names:
            break
    more = bool(names) and (len(names) > limit or index < len(prefixes) - 1)
    stopped = False
    with ThreadPoolExecutor(max_workers=8) as pool:
        for start in range(0, min(len(names), limit), 8):
            batch = names[start:min(start + 8, limit)]
            for name, raw in zip(batch, pool.map(svc.store.get, batch)):
                if raw is None:
                    raise RuntimeError("A findings file could not be read. Refresh to retry.")
                rows = _jsonl(raw)
                for i in range((offset or 0) if name == after else 0, len(rows)):
                    row = rows[i]
                    if not isinstance(row, dict) or not row.get("key"):
                        continue
                    item = _finding_observation(row, name)
                    item_size = len(json.dumps(item, default=str, separators=(",", ":")))
                    if observations and (size + item_size > FINDINGS_PAGE_BYTES or len(observations) >= 6000):
                        next_cursor = {"after": name, "offset": i}
                        stopped = True
                        break
                    size += item_size + 1
                    observations.append(item)
                if stopped:
                    break
                next_cursor = {"after": name}
                if time.monotonic() - t0 >= 12:
                    stopped = True
                    break
            if stopped:
                break
    if not names or (not more and next_cursor == {"after": names[-1]}):
        next_cursor = None
    manual = read_manual_states(svc)
    manual_page = {key: manual[key] for key in {row["key"] for row in observations} if key in manual}
    return {"part": "findings", "observations": observations, "next": next_cursor, "manual": manual_page,
            "anchor": anchor.isoformat(), "days": days,
            **({"rules": rule_info(svc, {})} if not after else {})}


OVERVIEW_SNAPSHOT = "overview/findings-v1.json"
OVERVIEW_CHARTS = "overview/chart-summary.json"
CIS_SCAN_SNAPSHOT = "overview/cis-scan.json"
OVERVIEW_FIELDS = ("resource_id", "resource_name", "resource_type", "severity", "compartment_path", "region", "rule_id", "rule_name")


def last_cis_outcomes(store):
    """Summarize controls once per full scan using the plan to detect missing shards."""
    from .status import LAST_FULL, _part
    full = store.get_json(LAST_FULL) or {}
    run = full.get("run_id")
    if not run:
        return None
    manifest = store.get_json(f"runs/{run}/manifest.json") or {}
    config = store.get_json(f"runs/{run}/config.json") or {}
    rules = [r for r in config.get("rules", []) if r["id"].startswith("CIS-") and r.get("enabled", True)]
    if not rules:
        return None
    from .ruleset import RuleSet
    ruleset = RuleSet.from_dict(config)
    states = {r["id"]: [] for r in rules}
    prefix = f"summaries/{_part(run)}/run={run}/"
    summaries = dict(store.iter_json_objects(prefix)) if hasattr(store, "iter_json_objects") else None

    problems = {rid: [] for rid in states}

    def job_result(job):
        region, kind = job["region"], job["resource_type"]
        ids = [r.id for r in ruleset.rules_for(kind, region) if r.id in states]
        if not ids:
            return []
        name = f"{prefix}region={region}/type={kind}/shard={job.get('shard', 0)}.json"
        summary = (summaries.get(name) if summaries is not None else store.get_json(name)) or {}
        results = []
        for rid in ids:
            stats = summary.get("rules", {}).get(rid)
            errors = summary.get("errors", [])
            failed = (summary.get("errors_total", 0) > len(errors) or
                      any(e.get("rule_id") in (None, rid) for e in errors))
            if rid == "CIS-1.7" and stats and "unassessed" in stats:
                failed = (bool(stats["unassessed"]) or summary.get("errors_total",0)>len(errors) or
                          any(e.get("rule_id") in (None,rid) and not e.get("unavailable_fields") for e in errors))
            if stats and stats.get("non_compliant"):
                outcome = "Not met"
            elif stats is None or failed:
                outcome = "Incomplete"
            else:
                outcome = "Met" if stats.get("evaluated") else "Empty"
            reason = ""
            if outcome == "Incomplete":
                relevant = next((e for e in errors if e.get("rule_id") in (None, rid)), {})
                raw = str(relevant.get("error") or "").lower()
                if rid == "CIS-1.7" and stats and errors and all(e.get("unavailable_fields") for e in errors):
                    reason = f"MFA was evaluated for {stats['evaluated']} user records. The scanner skipped other accounts after OCI rejected requests for their credential details"
                elif not summary:
                    reason = "The scan did not return a result"
                elif "429" in raw or "toomanyrequests" in raw:
                    reason = "OCI limited the scanner’s requests before it could finish"
                elif "timeout" in raw or "timed out" in raw:
                    reason = "The check ran out of time"
                elif "notauthorized" in raw or "403" in raw or "404" in raw:
                    reason = "OCI could not find the resource or allow the scanner to read it"
                elif failed:
                    reason = "The scanner reported an error while checking this control"
                else:
                    reason = "The job finished without recording this control’s result"
            results.append((rid, outcome, reason, region))
        return results
    with ThreadPoolExecutor(max_workers=6) as pool:
        for rows in pool.map(job_result, manifest.get("plan", [])):
            for rid, outcome, reason, region in rows:
                states[rid].append(outcome)
                if reason:
                    problems[rid].append((reason,region))
    counts = {"Met": 0, "Not met": 0, "Incomplete": 0}
    outcomes = {}
    unassessed = []
    for rid, results in states.items():
        outcome = "Incomplete"
        if "Not met" in results:
            outcome = "Not met"
        elif "Met" in results and "Incomplete" not in results:
            outcome = "Met"
        if outcome == "Incomplete":
            reasons = {}
            for message, region in problems[rid]:
                reasons.setdefault(message, set()).add(region)
            reason = ". ".join(f"{message} in {', '.join(sorted(regions))}" for message, regions in reasons.items())
            if not reason:
                reason = "No applicable resources were evaluated" if results else "No scan job was scheduled for this control’s scope"
            reason += ". Compliance could not be determined."
            unassessed.append({"rule_id": rid, "reason": reason})
        outcomes[rid] = outcome
        counts[outcome] += 1
    return {"run_id": run, "counts": counts, "unassessed": unassessed, "outcomes": outcomes}


def refresh_overview_charts(svc):
    destination = getattr(svc, "overview_store", None)
    if destination is None:
        return
    for _ in range(4):
        # Claim the output version before reading inputs. Concurrent publishers must
        # reload the latest findings, rules and manual states if their write loses.
        _, etag = destination.get_with_etag(OVERVIEW_CHARTS)
        snapshot = svc.store.get_json(OVERVIEW_SNAPSHOT)
        if snapshot is None:
            return
        groups, resources = {}, set()
        fields = ("severity", "resource_type", "compartment_path", "region")
        manual = read_manual_states(svc, strict=True)
        rules = rule_info(svc, {}, strict=True)
        today = datetime.now(timezone.utc).date().isoformat()
        expirations = [item["expires_on"] for item in manual.values()
                       if item.get("state", "SUPPRESSED") == "SUPPRESSED" and (item.get("expires_on") or "") > today]
        for row in apply_manual_states(snapshot, manual)["findings"]:
            if row["status"] != "OPEN" or row.get("rule_id") in {"HRA-1.1", "HRA-1.2", "PA-1.1", "PA-1.2"}:
                continue
            if rules.get(row.get("rule_id"), {}).get("disabled"):
                continue
            key = tuple(row.get(field) for field in fields)
            groups[key] = groups.get(key, 0) + 1
            resources.add(row.get("resource_id"))
        summary = {"built_at": snapshot["built_at"], "expires_on": min(expirations, default=None),
                   "rules": {rid: {"categories": r.get("categories") or []} for rid, r in rules.items()},
                   "cis_scan": svc.store.get_json(CIS_SCAN_SNAPSHOT),
                   "affected_resources": len(resources),
                   "groups": [dict(zip(fields, key), count=count, status="OPEN") for key, count in groups.items()]}
        body = json.dumps(summary, separators=(",", ":"))
        saved = (destination.put_if_match(OVERVIEW_CHARTS, body, etag) if etag else
                 destination.put_new(OVERVIEW_CHARTS, body))
        if saved:
            return
    raise RuntimeError("Overview summary changed during publication")


def build_overview_snapshot(svc):
    """Read indexed current findings once per scheduled scan cycle."""
    now = datetime.now(timezone.utc)
    rows = svc.store.open_overview_rows(now.date()) if hasattr(svc.store, "open_overview_rows") else [
        {"key": row["key"], "status": row["status"], "state": row.get("state"),
         "firstSeen": row.get("firstSeen"), "lastSeen": row["lastSeen"],
         **{field: row["metadata"].get(field) for field in OVERVIEW_FIELDS}}
        for row in svc.store.iter_current_findings(date.min.isoformat(), now.date().isoformat())
        if row["status"] == "OPEN"
    ]
    rules = {key: {"categories": rule.get("categories") or []}
             for key, rule in rule_info(svc, {}).items()}
    snapshot = {"built_at": now.isoformat(), "findings": rows, "rules": rules}
    result = last_cis_outcomes(svc.store)
    if result:
        svc.store.put_json(CIS_SCAN_SNAPSHOT, result)
    svc.store.put_json(OVERVIEW_SNAPSHOT, snapshot)
    refresh_overview_charts(svc)
    if getattr(svc, "archive", None):
        svc.archive.save(f"posture/dt={now.date()}/open-findings.json", json.dumps(snapshot, default=str))


def current_findings(svc, days, query):
    today = datetime.now(timezone.utc).date()
    anchor = date.fromisoformat(query["anchor"][0]) if query.get("anchor") else today
    lower = anchor - timedelta(days=days - 1) if days else date.min
    day = date.fromisoformat(query["day"][0]) if query.get("day") else anchor
    page = (query.get("page") or [""])[0]
    limit = max(1, min(int((query.get("limit") or ["150"])[0]), 150))
    if not lower <= day <= anchor <= today or len(page) > 4096 or (page and not query.get("day")):
        raise ValueError("Invalid findings cursor.")
    rows, next_page = [], None
    for attempt in range(7):
        if attempt == 6 and not page:
            available = svc.store.latest_finding_day(lower, day)
            if not available:
                break
            day = date.fromisoformat(available)
        rows, next_page = svc.store.current_findings_page(day.isoformat(), page, limit)
        if rows or next_page or day == lower:
            break
        day -= timedelta(days=1)
        page = ""
    if next_page:
        cursor = {"day": day.isoformat(), "page": next_page}
    elif rows and day > lower:
        cursor = {"day": (day - timedelta(days=1)).isoformat()}
    else:
        cursor = None
    manual = read_manual_states(svc) if not query.get("day") else read_manual_states(svc, allow_cache=True)
    return {"part": "findings", "current": rows, "next": cursor, "anchor": anchor.isoformat(), "days": days,
            "manual": {row["key"]: manual[row["key"]] for row in rows if row["key"] in manual},
            **({"rules": rule_info(svc, {})} if not query.get("day") else {})}


def suppressed_current_findings(svc, days, view="SUPPRESSED"):
    from .finding_state import is_suppressed
    today = datetime.now(timezone.utc).date()
    lower = (today - timedelta(days=days - 1)).isoformat() if days else ""
    manual = {key: item for key, item in read_manual_states(svc).items() if (item.get("state") == "RESOLVED" if view == "RESOLVED" else is_suppressed(item, today))}
    with ThreadPoolExecutor(max_workers=8) as pool:
        rows = [row for row in pool.map(svc.store.current_finding, manual)
                if row and row["status"] != "RESOLVED" and row["lastSeen"][:10] >= lower]
    return {"current": rows, "rules": rule_info(svc, {}),
            "manual": {row["key"]: manual[row["key"]] for row in rows}}


_search_metadata_cache: dict = {}
_FINDINGS_METADATA_TTL = 10


def _search_metadata(svc, continuation, include_ownership):
    from .finding_state import RESOURCE_TRACKERS, legacy_trackers

    key = (id(svc.config_store), svc.config_object if hasattr(svc, "config_object") else None, include_ownership)
    hit = _search_metadata_cache.get(key)
    live = getattr(svc.config_store, "ctx", None) is not None
    if live and continuation and hit and time.monotonic() - hit[0] < _FINDINGS_METADATA_TTL:
        return hit[1]
    with ThreadPoolExecutor(max_workers=2) as pool:
        rule_read = pool.submit(rule_info, svc, {})
        manual = read_manual_states(svc)
        rules = rule_read.result()
    trackers = {}
    if include_ownership:
        saved = svc.config_store.get_json(RESOURCE_TRACKERS) or {}
        trackers = {**legacy_trackers(manual), **saved.get("items", {})}
    metadata = rules, manual, trackers
    if live:
        if len(_search_metadata_cache) >= 32:
            _search_metadata_cache.clear()
        _search_metadata_cache[key] = (time.monotonic(), metadata)
    return metadata


def _finding_search_terms(text, rules, trackers):
    # These labels and numeric date/time words can appear only in the browser's display.
    display_labels = ("root", "unassigned", "open", "resolved", "suppressed", "am", "pm")
    terms = []
    for term in dict.fromkeys(text.split()):
        if (not term.isascii() or any(term in label for label in display_labels)
                or re.fullmatch(r"\d+(?:[/:,]\d*)*[,]?", term)):
            continue
        rule_ids = tuple(sorted(rid for rid, info in rules.items() if any(
            term in str(info.get(field, "")).lower() for field in ("description", "remediation"))))
        resource_ids = tuple(sorted(rid for rid, tracker in trackers.items() if any(
            term in str(tracker.get(field, "")).lower() for field in ("owner", "ticket", "notes"))))
        # Bound the SQL expression. The browser can still match exceptionally broad terms.
        if len(rule_ids) + len(resource_ids) <= 24:
            terms.append((term, rule_ids, resource_ids))
        if len(terms) == 8:
            break
    return terms


def search_current_findings(svc, days, query, include_ownership):
    today = datetime.now(timezone.utc).date()
    anchor = date.fromisoformat(query["anchor"][0]) if query.get("anchor") else today
    page = query.get("page", [""])[0]
    limit = max(1, min(int(query.get("limit", ["50"])[0]), 150))
    text = query.get("q", [""])[0].lower()
    compartment = query.get("compartment", [""])[0].strip().lower()
    if anchor > today or len(page) > 8192 or len(text) > 512 or len(compartment) > 512:
        raise ValueError("Invalid Findings search.")
    rules, manual, trackers = _search_metadata(svc, bool(page), include_ownership and bool(text))
    terms = _finding_search_terms(text, rules, trackers)
    lower = anchor - timedelta(days=days - 1) if days else date.min
    view = query.get("view", [""])[0]
    options = {"view": view} if view in ("OPEN", "RESOLVED") and getattr(svc.store, "status_search_ready", False) is True else {}
    if view in ("OPEN", "DISABLED") and getattr(svc.store, "status_search_ready", False) is True:
        disabled = [rid for rid, rule in rules.items() if rule.get("disabled")]
        if view == "DISABLED" and not disabled:
            return {"current": [], "rules": rules, "next": None, "manual": {}, "anchor": anchor.isoformat()}
        if disabled:
            options.update(view=view, disabled_rules=disabled)
    category = query.get("category", [""])[0].strip().lower()
    if category and getattr(svc.store, "status_search_ready", False) is True:
        def matches(rule):
            labels = rule.get("categories") or []
            for value in ([labels] if isinstance(labels, str) else labels):
                for part in value.split(","):
                    label = part.strip().lower()
                    if ("obp" if label == "oracle best practices" else label) == category:
                        return True
            return False

        selected = sorted(rid for rid, rule in rules.items() if matches(rule))
        if not selected:
            return {"current": [], "rules": rules if not page else {}, "next": None, "manual": {}, "anchor": anchor.isoformat()}
        options["category_rules"] = selected
    rows, next_page = svc.store.search_current_findings(lower.isoformat(), anchor.isoformat(), compartment, terms, page, limit, **options)
    return {"current": rows, "rules": rules if not page else {}, "anchor": anchor.isoformat(),
            "next": {"page": next_page} if next_page else None,
            "manual": {row["key"]: manual[row["key"]] for row in rows if row["key"] in manual}}


def finding_checks(store, key, before):
    if not key or len(key) > 1024 or len(before) > 128:
        raise ValueError("Invalid finding timeline request.")
    if hasattr(store, "finding_check_page"):
        return store.finding_check_page(key, before)
    history = store.current_finding_history(key) or {}
    points = history.get("points", {})
    exact_times = history.get("checkTimes", {})
    runs = [run for run in sorted(points, reverse=True) if not before or run < before][:16]
    entries = []
    for run in runs[:15]:
        at, status, source, _ = points[run]
        started = run_time(run)
        time_kind = "checked" if exact_times.get(run) == at else "run_started" if at == started else "recorded"
        entries.append({"run": run, "at": at, "status": status, "source": source, "time_kind": time_kind})
    return {"checks": entries, "next": runs[14] if len(runs) > 15 else None}


def finding_evidence(store, source, key, resolved, archive=None, checked_at=None):
    if not FINDINGS_OBJECT.fullmatch(source) or not key or len(key) > 4096:
        raise ValueError("Invalid finding evidence request.")
    raw = store.get(source)
    if raw is None and archive is not None:
        raw = archive.read(source)
    # Older retries named the archived shard in the timeline while NoSQL kept
    # the canonical shard. Only reuse a record from the exact observation.
    fallback = raw is None and checked_at and re.search(r"-retry-\d+\.jsonl$", source)
    if fallback:
        raw = store.get(re.sub(r"-retry-\d+\.jsonl$", ".jsonl", source))
    for row in _jsonl(raw or b""):
        if fallback and (not isinstance(row, dict) or
                         parse_ts(row.get("checked_at") or row.get("observed_at")) is None or
                         parse_ts(row.get("checked_at") or row.get("observed_at")) != parse_ts(checked_at) or
                         f"/run={row.get('run_id')}/" not in source):
            continue
        if not isinstance(row, dict) or row.get("key") != key:
            continue
        if (row.get("status") == "RESOLVED") != resolved and _finding_observation(row, source)["resolved"] != resolved:
            continue
        evidence = row.get("scan_evidence") or row.get("resolution_evidence") or (
            {"result": "finding_detected", "configuration": row["resource"]} if row.get("resource") else None)
        if evidence and row.get("rule_id", "").startswith("NIST-") and not resolved:
            evidence = {**evidence, "observed": row.get("details") or {}, "message": row.get("message")}
        if evidence and _size(evidence) > 4_000_000:
            return {**evidence, "configuration": None, "oversized": True}
        return evidence
    return None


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
        run = r.get("run_id") or ""
        e = self.d.setdefault(key, {"ev": [], "msg": None, "msg_run": "", "any": None, "any_run": ""})
        observation = _finding_observation(r, None)
        e["ev"].append((run, observation["status"], observation["at"], r.get("resolved_at"), r.get("first_seen")))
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


def aggregate_changes(records: list[dict], include_policy_statements: bool = False) -> list[dict]:
    changes: dict[str, dict] = {}
    attributions = []
    for c in records:
        if c.get("kind") == "attribution":
            attributions.append(c)
        elif c.get("kind") == "change":
            changes[c["change_id"]] = dict(c)
    for a in attributions:
        c = changes.get(a.get("change_id"))
        if c:
            c.update({k: a.get(k) for k in ("changed_at", "actor", "time_source", "audit_events")})
    out = [_compact_change(c, include_policy_statements) for c in changes.values()]
    out.sort(key=lambda c: c.get("changed_at") or "", reverse=True)
    return out


def _read_many(store, names: list[str], parse, consume=None) -> list:
    """Reads and parses objects in parallel. With `consume`, each parsed file is handed over and dropped at once."""
    def one(n):
        raw = store.get(n)
        item = parse(raw) if raw else None
        if consume is not None and item is not None:
            consume(item)
            return None
        return item
    with ThreadPoolExecutor(max_workers=8) as ex:
        return [x for x in ex.map(one, names) if x is not None]


def _jsonl(raw: bytes) -> list[dict]:
    rows = []
    for line in raw.decode("utf-8", "replace").splitlines():
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue
    return rows


def _json(raw: bytes):
    try:
        return json.loads(raw)
    except ValueError:
        return None


def rule_info(svc, fallback: dict[str, str], *, strict=False) -> dict[str, dict]:
    """Explanation of every rule, from the rules file in the config bucket (so findings from older scans get it too)."""
    info = {rid: {"remediation": rem} for rid, rem in fallback.items()}
    try:
        read = getattr(svc.config_store, "get_metadata_json", svc.config_store.get_json)
        doc = read(svc.config_object) or {}
    except Exception:  # noqa: BLE001 - explanations are optional; never fail the page for them
        if strict:
            raise
        log.exception("could not read the rules file")
        return info
    for r in doc.get("rules", []):
        logic = {k: r[k] for k in ("violation_when", "compliant_when", "plugin", "settings", "scope", "resource_type",
                                   "resource_types") if k in r}
        info[r.get("id")] = {k: v for k, v in {
            "name": r.get("name"), "description": r.get("description"), "remediation": r.get("remediation"),
            "disabled": bool(r.get("plugin") and r.get("enabled") is False), "disable_events": r.get("disable_events"),
            "severity": r.get("severity"), "logic": logic, "references": r.get("references"), "categories": r.get("categories"),
            "categories_provisional": r.get("categories_provisional")}.items() if v}
    for watch in (doc.get("change_tracking") or {}).get("watch", []):
        if watch.get("id") and watch.get("categories"):
            info.setdefault(watch["id"], {"categories": watch["categories"], "categories_provisional": watch.get("categories_provisional", False)})
    return info


ACTIVITY_MIN_DAYS = 30        # the timeline is most useful over a longer window than the findings view
MAX_ACTIVITY = 3000


def load_activity(store, days: int, comp_names=None, include_values=False) -> list[dict]:
    today = datetime.now(timezone.utc).date()
    names: list[str] = []
    for i in range(max(days, ACTIVITY_MIN_DAYS)):
        names += [n for n in store.list(f"activity/dt={(today - timedelta(days=i)).isoformat()}/") if n.endswith(".json")]
    by_id = {}
    for r in _read_many(store, names, _json):
        if not isinstance(r, dict) or r.get("kind") != "activity":
            continue
        key = r.get("event_id") or json.dumps(r, sort_keys=True)
        if r.get("source") == "audit-log" or by_id.get(key, {}).get("source") != "audit-log":
            by_id[key] = r
    recs = [_compact_activity(r, include_values) for r in by_id.values()]
    recs.sort(key=lambda r: r.get("event_time") or "", reverse=True)
    recs = recs[:MAX_ACTIVITY]
    if comp_names is not None:                  # older records have only the OCID: fill from the cache, no API calls
        found = comp_names.lookup({r["resource"].get("compartment_id") for r in recs if not r.get("compartment_path") and r.get("resource")})
        for r in recs:
            if not r.get("compartment_path"):
                r["compartment_path"] = found.get((r.get("resource") or {}).get("compartment_id"))
    return recs


def _size(payload: dict) -> int:
    return len(json.dumps(payload, default=str, separators=(",", ":")))


def build_payload(svc, days: int, include_policy_statements: bool = False) -> dict:
    today = datetime.now(timezone.utc).date()
    f_names: list[str] = []
    for i in range(days):
        d = today - timedelta(days=i)
        f_names += [n for n in svc.store.list(f"findings/dt={d.isoformat()}/") if n.endswith(".jsonl")]
    agg = FindingAgg()
    _read_many(svc.store, f_names, _jsonl, agg.add_all)
    changes: list[dict] = []
    activity: list[dict] = []
    if svc.history_store is not None:
        activity = load_activity(svc.history_store, days, CompartmentNames(svc.store), include_policy_statements)
        c_names = [n for n in svc.history_store.list("changes/") if n.endswith(".json")]
        changes = aggregate_changes([c for c in _read_many(svc.history_store, c_names, _json) if isinstance(c, dict)],
                                    include_policy_statements)
    payload = {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "days": days,
               "files": {"findings": len(f_names), "changes": len(changes), "activity": len(activity)},
               "findings": agg.result(), "rules": rule_info(svc, agg.remediation), "changes": changes, "activity": activity, "truncated": False}
    # Functions responses are limited to ~6 MB. Shed in order of least value: oldest changes, then resolved
    # findings, then low-severity open findings. Each pass cuts in proportion to the overshoot.
    size = _size(payload)
    sev = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    while size > MAX_BYTES:
        payload["truncated"] = True
        keep = max(0.1, MAX_BYTES / size * 0.85)
        if payload["activity"]:
            payload["activity"] = payload["activity"][: int(len(payload["activity"]) * keep)]
        elif payload["changes"]:
            payload["changes"] = payload["changes"][: int(len(payload["changes"]) * keep)]
        else:
            fs = sorted(payload["findings"], key=lambda f: (f["status"] == "OPEN", sev.get(f["severity"], 0), f["lastSeen"] or ""),
                        reverse=True)
            if len(fs) <= 1:
                break
            payload["findings"] = fs[: int(len(fs) * keep)]
        size = _size(payload)
    return payload


# ---- progressive loading: the page asks for one part at a time so slow parts never block fast ones -------------------
CHUNK = 500                    # objects read per request: small enough to answer in a couple of seconds
NAMES_TTL = 60                 # how long a listing is reused, so the chunks of one load see the same list
READ_WORKERS = 24              # reads are network waits, not CPU: many in flight
CHUNK_SECONDS = 40             # stop reading and hand back what we have (the page asks for the rest)
_names_cache: dict = {}        # (bucket, kind, days) -> (time, names)
_rec_cache: dict = {}          # (bucket, object name) -> compact record. Objects are write-once, so this never goes stale.
MAX_REC_CACHE = 30000


def _key(store, *parts):
    return (getattr(store, "bucket", id(store)), *parts)


def _finding_day_names(store, prefix):
    key = _key(store, prefix)
    cached = _names_cache.get(key)
    if cached and time.time() - cached[0] < NAMES_TTL:
        return cached[1]
    names = sorted(n for n in store.list(prefix) if FINDINGS_OBJECT.fullmatch(n))
    _names_cache[key] = (time.time(), names)
    return names


def _finding_days(store, lower, ceiling):
    prefix = "findings/dt="
    indexed_days = getattr(store, "findings_days", None)
    if indexed_days and (days := indexed_days(lower, ceiling)) is not None:
        return days
    key = _key(store, prefix, "groups")
    cached = _names_cache.get(key)
    if cached and time.time() - cached[0] < NAMES_TTL:
        days = cached[1]
    else:
        days = sorted((group for group in store.list_groups("findings/")
                       if re.fullmatch(r"findings/dt=\d{4}-\d\d-\d\d/", group)), reverse=True)
        _names_cache[key] = (time.time(), days)
    start, end = f"{prefix}{lower.isoformat()}/", f"{prefix}{ceiling.isoformat()}/"
    return [day for day in days if start <= day <= end]


def _names(store, kind: str, days: int = 0) -> list[str]:
    k = _key(store, kind, days)
    hit = _names_cache.get(k)
    if hit and time.time() - hit[0] < NAMES_TTL:
        return hit[1]
    if kind == "changes":
        names = sorted(n for n in store.list("changes/") if n.endswith(".json"))
    else:                                  # activity: newest day first, so recent events reach the page first
        today = datetime.now(timezone.utc).date()
        prefixes = (sorted((p for p in store.list_groups("activity/") if re.fullmatch(r"activity/dt=\d{4}-\d\d-\d\d/", p)),
                           reverse=True) if days is None else
                    [f"activity/dt={(today - timedelta(days=i)).isoformat()}/" for i in range(max(days, ACTIVITY_MIN_DAYS))])
        with ThreadPoolExecutor(max_workers=8) as ex:
            found = list(ex.map(lambda p: sorted(n for n in store.list(p) if n.endswith(".json")), prefixes))
        names = [n for day in found for n in day]
    _names_cache[k] = (time.time(), names)
    return names


def _identity_activity(rec, details):
    if (rec.get("base_category") or rec.get("category")) != "Users & groups":
        return {}
    event, before, after = identity_values(details)
    result = {dst: value[:300] for dst, src in (
        ("target", "adminResourceName"), ("member", "adminRefResourceName"),
        ("domain", "domainDisplayName"), ("actor", "actorDisplayName"))
        if isinstance(value := event.get(src), str) and value}
    if not event.get("adminValuesRemoved"):
        before = {}
    if not event.get("adminValuesAdded"):
        after = {}
    if before is None or after is None:
        return result
    if ("addresses" in before or "addresses" in after) and before.get("addresses") != after.get("addresses"):
        result["address_changed"] = True
    result["fields"] = [{"path": key, "name": label, "before": _trim(before[key]), "after": _trim(after[key])}
                        for key, label in (("displayName", "Display name"), ("userName", "Username"),
                                           ("description", "Description"), ("active", "Account active"))
                        if key in before and key in after and before[key] != after[key]
                        and all(isinstance(value, (str, bool, int)) or value is None for value in (before[key], after[key]))]
    if isinstance(after.get("members"), list):
        def members(values):
            return {str(entry.get("value") or entry.get("ocid"))[:300]:
                    str(entry.get("display") or entry.get("displayName") or entry.get("ocid") or entry.get("value"))[:300]
                    for entry in values[:100] if isinstance(entry, dict) and (entry.get("ocid") or entry.get("value"))}
        current = members(after["members"])
        if isinstance(before.get("members"), list) and max(len(after["members"]), len(before["members"])) <= 100:
            previous = members(before["members"])
            result["members_added"] = [value for key, value in current.items() if key not in previous]
            result["members_removed"] = [value for key, value in previous.items() if key not in current]
        elif current:
            result["members_recorded"] = list(current.values())
            result["members_total"] = len(after["members"])
    extras = audit_field_diff(before, after)
    handled = {row["path"] for row in result["fields"]}
    if result.get("address_changed"):
        handled.add("addresses")
    if any(result.get(k) for k in ("members_added", "members_removed", "members_recorded")):
        handled.add("members")
    return {**result, "_extra_diff": [row for row in extras if row["path"] not in handled]}


def _compact_activity(rec: dict, include_values=False) -> dict:
    details = rec.get("details") or {}
    identity = _identity_activity(rec, details)
    resource = rec.get("resource") or {}
    audit_diff = rec.get("audit_diff") or []
    if not audit_diff and rec.get("source") == "audit-log" and str(rec.get("category", "")).startswith("Network security"):
        _, before, after = identity_values(details)
        if before is not None and after is not None:
            audit_diff = [row for row in audit_field_diff(before, after) if network_rule_field(row["path"])]
    described = {row["path"] for row in audit_diff}
    ignore_fields = rec.get("ignorable_fields") or rec.get("ignored_fields")
    if not ignore_fields and rec.get("source") == "audit-log" and str(rec.get("operation", "")).startswith(("create", "update")):
        details_event, before, after = identity_values(details)
        if before is not None and after is not None:
            ignore_fields = sorted({row["path"].removesuffix("[]") for row in audit_field_diff(before, after)} | described)
        elif described and not {"adminValuesRemoved", "adminValuesAdded"}.intersection(details_event):
            ignore_fields = sorted(described)
    if identity:
        handled = {row["path"] for row in identity.get("fields", [])}
        if identity.get("address_changed"):
            handled.add("addresses")
        if any(identity.get(k) for k in ("members_added", "members_removed", "members_recorded")):
            handled.add("members")
        described.update(handled)
        audit_diff = [row for row in audit_diff if row["path"] not in handled]
        audit_diff += [row for row in identity.pop("_extra_diff", []) if row["path"] not in described]
    formatted = []
    for row in audit_diff:
        if not include_values or row.get("values_hidden"):
            formatted.append({"path": row["path"], "op": row["op"], "values_hidden": True})
            continue
        summary = summarize_network_rule_change(row)
        formatted.append({**row, **{key: _trim(row[key]) for key in ("before", "after") if key in row},
                          **({"rule_summary": summary} if summary else {})})
    return {**rec, "audit_diff": formatted, "details": {k: _trim(v) for k, v in details.items()},
            **({"ignorable_fields": ignore_fields} if ignore_fields else {}),
            **({"identity": identity, "resource": {**resource, "name": identity.get("target") or resource.get("name")}}
               if identity else {})}


def _enrich_history(svc, part, rows):
    if part == "activity":
        recs = [r for r in rows if r.get("kind") == "activity"]
        wanted = {r["resource"].get("compartment_id") for r in recs if not r.get("compartment_path") and r.get("resource")}
        found = _compartment_names(svc).lookup(wanted) if wanted else {}
        for r in recs:
            if not r.get("compartment_path"):
                r["compartment_path"] = found.get((r.get("resource") or {}).get("compartment_id"))
    elif part == "changes" and rows and getattr(svc, "config_store", None):
        from .changes import read_change_suppressions
        suppressed, _ = read_change_suppressions(svc.config_store)
        rows = [{**row, "suppressed": True} if row.get("change_id") in suppressed else row for row in rows]
    return rows


def _compartment_names(svc):
    history = getattr(svc, "history_store", None)
    store = history if getattr(history, "indexed_history_ready", False) else svc.store
    key = _key(store, "compartment_paths")
    now = time.monotonic()
    cached = _compartment_cache.get(key)
    if cached and now - cached[0] < 300:
        return cached[1]
    names = CompartmentNames(store)
    try:
        names.lookup(())
    except ServiceError as error:
        if error.status != 429:
            raise
        return cached[1] if cached else CompartmentNames(None)
    _compartment_cache[key] = (now, names)
    return names


def _indexed_history_payload(svc, part, days, cursor, limit, include_policy_statements, after):
    from .indexed_history import page
    t0 = time.perf_counter()
    store = svc.history_store
    if len(after) > 10_000 or (after and not after.startswith("v2:")):
        raise ValueError("Invalid indexed history cursor.")
    token, offset = json.loads(after[3:]) if after else ("", 0)
    if not isinstance(token, str) or not isinstance(offset, int) or not 0 <= offset < 50:
        raise ValueError("Invalid indexed history cursor.")
    batch, next_token = page(store.client, store.indexed_history_table, store.compartment_id, part, days, token, limit)
    compact = _compact_activity if part == "activity" else _compact_change
    rows, size, consumed = [], 0, offset
    for item in batch[offset:]:
        record = item.get("record")
        if record is None:
            record = store.get_json(item["source_name"])
        if isinstance(record, dict):
            result = compact(record, include_policy_statements)
            count = _size(result)
            if rows and size + count > MAX_BYTES - 100_000:
                break
            rows.append(result)
            size += count + 1
        consumed += 1
    if consumed < len(batch):
        after = "v2:" + json.dumps([token, consumed], separators=(",", ":"))
    elif next_token:
        after = "v2:" + json.dumps([next_token, 0], separators=(",", ":"))
    else:
        after = None
    loaded = cursor + consumed - offset
    return {"part": part, "rows": _enrich_history(svc, part, rows),
            "next": loaded if after else None, "after": after, "total": loaded if not after else None,
            "ms": round((time.perf_counter() - t0) * 1000)}


def chunk_payload(svc, part: str, days: int, cursor: int, limit: int, include_policy_statements: bool = False,
                  after: str = "", by="time", value=None, bounds=None) -> dict:
    t0 = time.time()
    store = svc.history_store
    if store is None:
        return {"part": part, "rows": [], "next": None, "total": 0, "ms": 0}
    if getattr(svc, "v3_reader", None) is not None:
        compact = ((lambda rec: _compact_activity(rec, include_policy_statements)) if part == "activity" else
                   (lambda rec: rec if include_policy_statements else {k: v for k, v in rec.items() if k != "policy_statements"}))
        payload = svc.v3_reader.history(part, days, cursor, limit, after, compact, by, value, bounds)
        return {**payload, "rows": _enrich_history(svc, part, payload["rows"])}
    if getattr(store, "indexed_history_ready", False):
        return _indexed_history_payload(svc, part, days, cursor, limit, include_policy_statements, after)
    names = _names(store, part, days if part == "activity" else 0)
    if after:
        if len(after) > 800 or not after.startswith(f"{part}/") or not after.endswith(".json"):
            raise ValueError("Invalid history cursor.")
        order = (lambda n: (-date.fromisoformat(n[12:22]).toordinal(), n)) if part == "activity" else (lambda n: n)
        marker = order(after)
        cursor = next((i for i, n in enumerate(names) if order(n) > marker), len(names))
    wanted = names[cursor: cursor + limit]
    compact = ((lambda rec: _compact_change(rec, include_policy_statements)) if part == "changes"
               else (lambda rec: _compact_activity(rec, include_policy_statements)))
    rows, done, size = [], 0, 0
    def one(n):
        k = _key(store, n, include_policy_statements)
        if k in _rec_cache:
            return _rec_cache[k]
        raw = store.get(n)
        rec = _json(raw) if raw else None
        if not isinstance(rec, dict):
            return None
        rec = compact(rec)
        if len(_rec_cache) > MAX_REC_CACHE:
            _rec_cache.clear()
        _rec_cache[k] = rec
        return rec
    with ThreadPoolExecutor(max_workers=READ_WORKERS) as ex:
        for i in range(0, len(wanted), READ_WORKERS * 4):          # sub-batches, so the time limit is honoured
            if done and time.time() - t0 > CHUNK_SECONDS:
                break
            batch = wanted[i: i + READ_WORKERS * 4]
            for record in ex.map(one, batch):
                if record is not None:
                    count = _size(record)
                    if rows and size + count > MAX_BYTES - 100_000:
                        break
                    rows.append(record)
                    size += count + 1
                done += 1
            if done < i + len(batch):
                break
    nxt = cursor + done
    return {"part": part, "rows": _enrich_history(svc, part, rows), "next": nxt if nxt < len(names) else None,
            "after": wanted[done - 1] if done else after or None, "total": len(names),
            "ms": int((time.time() - t0) * 1000)}


SUMMARY_KEY = "summaries7d/findings-7d.json"       # outside summaries/ so the scan-summary readers never see it
SUMMARY_DAYS = 7
SUMMARY_VERSION = 2
SUMMARY_MAX_AGE = 6 * 3600


def build_findings_summary(svc, days: int = SUMMARY_DAYS, run_id: str | None = None) -> dict:
    """Pre-aggregated findings for the default window. Written by the orchestrator (the viewer has no write access)."""
    p = findings_payload(svc, days, use_summary=False)
    p["schema_version"] = SUMMARY_VERSION
    p["built_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    p["covers_run"] = run_id          # the run whose results it includes; a newer run makes it stale
    svc.store.put_json(SUMMARY_KEY, p)
    return p


def _read_summary(svc, days: int):
    if days != SUMMARY_DAYS:
        return None
    try:
        p = svc.store.get_json(SUMMARY_KEY)
    except Exception:  # noqa: BLE001 - fall back to live
        return None
    if not p or p.get("schema_version") != SUMMARY_VERSION or p.get("days") != days or not p.get("built_at"):
        return None
    age = (datetime.now(timezone.utc) - datetime.fromisoformat(p["built_at"])).total_seconds()
    if age > SUMMARY_MAX_AGE:
        return None
    try:
        last = svc.store.get_json("status/last-run.json")
    except Exception:  # noqa: BLE001
        last = None
    if last and last.get("run_id") and p.get("covers_run") != last["run_id"]:
        return None          # a run has started since this was built: read the findings live until it is rebuilt
    return p


def findings_payload(svc, days: int, use_summary: bool = True) -> dict:
    t0 = time.time()
    if use_summary:
        hit = _read_summary(svc, days)
        if hit is not None:
            hit["rules"] = {**(hit.get("rules") or {}), **rule_info(svc, {})}
            hit["from_summary"] = True
            hit["ms"] = int((time.time() - t0) * 1000)
            return hit
    today = datetime.now(timezone.utc).date()
    f_names: list[str] = []
    for i in range(days):
        f_names += [n for n in svc.store.list(f"findings/dt={(today - timedelta(days=i)).isoformat()}/") if n.endswith(".jsonl")]
    agg = FindingAgg()
    _read_many(svc.store, f_names, _jsonl, agg.add_all)
    payload = {"part": "findings", "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "days": days,
               "files": {"findings": len(f_names)}, "findings": agg.result(), "rules": rule_info(svc, agg.remediation), "truncated": False}
    sev = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    while _size(payload) > MAX_BYTES and len(payload["findings"]) > 1:
        payload["truncated"] = True
        keep = max(0.1, MAX_BYTES / _size(payload) * 0.85)
        fs = sorted(payload["findings"], key=lambda f: (f["status"] == "OPEN", sev.get(f["severity"], 0), f["lastSeen"] or ""), reverse=True)
        payload["findings"] = fs[: int(len(fs) * keep)]
    payload["ms"] = int((time.time() - t0) * 1000)
    return payload


_manual_cache: dict = {}


def read_manual_states(svc, *, allow_cache=False, strict=False):
    from .finding_state import SUPPRESSIONS
    store = getattr(svc, "config_store", None)
    if store is None:
        return {}
    live = getattr(store, "ctx", None) is not None
    cache_key = (id(store), getattr(store, "bucket", ""))
    if live and allow_cache:
        cached = _manual_cache.get(cache_key)
        if cached and time.monotonic() - cached[0] < _FINDINGS_METADATA_TTL:
            return cached[1]
    try:
        if hasattr(store, "get_metadata_json"):
            document = store.get_metadata_json(SUPPRESSIONS)
        else:
            raw = store.get(SUPPRESSIONS)
            document = json.loads(raw) if raw else None
        items = (document or {}).get("items", {})
        if live:
            if len(_manual_cache) >= 32:
                _manual_cache.clear()
            _manual_cache[cache_key] = (time.monotonic(), items)
        return items
    except Exception:  # noqa: BLE001 - never fail the page for this
        if strict:
            raise
        return {}




def apply_suppressions(svc, payload: dict, include_ownership: bool = False) -> dict:
    """Overlay manual status while allowing later scans to reopen resolved findings."""
    result = apply_manual_states(payload, read_manual_states(svc), include_ownership)
    disabled = {rid: rule for rid, rule in rule_info(svc, {}).items() if rule.get("disabled")}
    if not disabled:
        return result
    findings = []
    for row in result.get("findings", []):
        rule = disabled.get(row.get("rule_id"))
        if rule and row.get("status") in ("OPEN", "NEW"):
            event = (rule.get("disable_events") or [{}])[-1]
            row = {**row, "status": "DISABLED", "manual_history": [*(row.get("manual_history") or []),
                   {**event, "action": "Rule disabled", "reason": "Rule is disabled. Compass will not run this rule to update the finding."}]}
        findings.append(row)
    return {**result, "findings": findings}


def apply_manual_states(payload: dict, items: dict, include_ownership: bool = False) -> dict:
    from .finding_state import suppression_expired
    if not items:
        return payload
    out = []
    today = datetime.now(timezone.utc).date()
    for f in payload["findings"]:
        it = items.get(f.get("key"))
        if not it:
            out.append(f)
            continue
        state = it.get("state", "SUPPRESSED")
        hist = list(it.get("history") or ([{"at": it.get("at"), "by": it.get("by"), "action": "suppressed", "reason": it.get("reason")}] if it.get("at") else []))
        g = {**f, "manual_history": hist if include_ownership else [h for h in hist if h.get("action") != "updated ownership"]}
        status_item = {k: v for k, v in it.items() if k not in ("owner", "ticket", "history")}
        if include_ownership and (it.get("owner") or it.get("ticket")):
            g["ownership"] = {"owner": it.get("owner", ""), "ticket": it.get("ticket", "")}
        if f.get("status") != "RESOLVED":
            if state == "SUPPRESSED" and suppression_expired(it, today):
                g["manual_history"] = g["manual_history"] + [{"at": it["expires_on"] + "T00:00:00Z", "action": "exception expired, reopened"}]
            elif state == "SUPPRESSED":
                g.update(status="SUPPRESSED", suppression=status_item, scanStatus=f.get("status"))
            elif state == "RESOLVED" and f.get("status") in ("OPEN", "NEW"):
                if (f.get("lastSeen") or "")[:19] > (it.get("at") or "")[:19]:
                    g["manual_history"] = g["manual_history"] + [{"at": f.get("lastSeen"), "by": "scan", "action": "found again, reopened"}]
                else:
                    g.update(status="RESOLVED", resolution=status_item, resolvedAt=it.get("at"))
        out.append(g)
    return {**payload, "findings": out}


def part_response(svc, part: str, days: int, cursor: int, limit: int, include_policy_statements: bool = False,
                  after: str = "", by="time", value=None, bounds=None) -> bytes:
    if bounds and (part == "findings" or not getattr(svc, "v3_reader", None)):
        raise ValueError("Date-range timeline is unavailable.")
    if by != "time" and (part == "findings" or not getattr(svc, "v3_reader", None)):
        raise ValueError("Indexed history is unavailable.")
    k = (_key(svc.store, "part", part, days, cursor, limit, include_policy_statements, after, by, value, bounds))
    hit = _cache.get(k)
    if hit and time.time() - hit[0] < CACHE_SECONDS:
        return hit[1]
    p = (apply_suppressions(svc, findings_payload(svc, days), include_policy_statements) if part == "findings" else
         chunk_payload(svc, part, days, cursor, limit, include_policy_statements, after, by, value, bounds))
    body = json.dumps(p, default=str, separators=(",", ":")).encode()
    _cache[k] = (time.time(), body)
    if len(_cache) > 200:
        for old in sorted(_cache, key=lambda x: _cache[x][0])[:100]:
            _cache.pop(old, None)
    return body


def data_response(svc, days: int, include_policy_statements: bool = False) -> bytes:
    k = (days, include_policy_statements)
    hit = _cache.get(k)
    if hit and time.time() - hit[0] < CACHE_SECONDS:
        return hit[1]
    body = json.dumps(apply_suppressions(svc, build_payload(svc, days, include_policy_statements), include_policy_statements), default=str, separators=(",", ":")).encode()
    _cache[k] = (time.time(), body)
    return body


def _page() -> str:
    p = Path(__file__).parent / "web" / "index.html"
    return p.read_text(encoding="utf-8") if p.exists() else "<h1>Viewer page is not bundled in this archive.</h1>"


def admin_info(path: str) -> dict | None:
    """What the page needs to know about the admin screen. None when it is not deployed.
    Behind the admin sign-in (the /admin deployment) enabled is true; on the open viewer it carries a link."""
    if os.environ.get("ADMIN_ENABLED", "").lower() != "true":
        return None
    if (path + "/").startswith("/admin/"):      # served through the /admin deployment, i.e. already signed in
        return {"enabled": True}
    return {"enabled": False, "url": os.environ.get("ADMIN_URL", "")}


def _capabilities(svc, path):
    admin = admin_info(path)
    enabled = bool((admin or {}).get("enabled"))
    return {
        "ok": True, "admin": admin,
        "overview_direct": enabled and os.getenv("OVERVIEW_DIRECT_JSON") == "true",
        "finops_direct": enabled and os.getenv("FINOPS_DIRECT_JSON") == "true",
        "finops_tab_endpoint": "api/admin/finops-dashboard" if enabled and os.getenv("FINOPS_SHARED_SESSION") == "true" else "",
        "current_findings": getattr(svc.store, "current_findings_ready", False),
        "indexed_history": bool(getattr(svc, "v3_reader", None)),
        "finding_search": callable(getattr(svc.store, "search_current_findings", None)),
    }


def serve(svc, method: str, url: str) -> tuple[int, str, str]:
    """Returns (status, content type, body)."""
    if method.upper() != "GET":
        return 405, "text/plain", "method not allowed"
    u = urlparse(url or "/")
    path = u.path.rstrip("/")
    if path.endswith("/api/health"):
        return 200, "application/json", json.dumps(_capabilities(svc, path))
    if path.endswith("/api/data"):
        try:
            days = max(1, min(90, int(parse_qs(u.query).get("days", ["7"])[0])))
        except ValueError:
            days = 7
        q = parse_qs(u.query)
        part = (q.get("part") or [""])[0]
        history_days = None if q.get("days") == ["all"] else days
        include_policy_statements = bool((admin_info(path) or {}).get("enabled"))
        if part == "ocid-names":
            from .ocid_names import resolve
            try:
                ids = q.get("id", [])
                return 200, "application/json", json.dumps({"names": resolve(svc, ids, admin=include_policy_statements)})
            except ValueError as e:
                return 400, "application/json", json.dumps({"error": str(e)})
        if part == "overview":
            try:
                snapshot = svc.store.get_json(OVERVIEW_SNAPSHOT)
                if snapshot is not None:
                    if q.get("paged") == ["1"]:
                        version = snapshot["built_at"]
                        if "version" in q and q["version"] != [version]:
                            return 409, "application/json", json.dumps({"error": "Overview snapshot changed."})
                        offset = (q.get("offset") or ["0"])[0]
                        rows = snapshot["findings"]
                        if not offset.isdecimal() or len(offset) > 10 or int(offset) > len(rows):
                            return 400, "application/json", json.dumps({"error": "Invalid overview offset."})
                        offset = int(offset)
                        # Bound the wire size even when resource names and finding keys are long.
                        page = []
                        size = 0
                        for row in rows[offset:offset + 2000]:
                            size += len(json.dumps(row).encode())
                            if page and size > 1_500_000:
                                break
                            page.append(row)
                        end = offset + len(page)
                        snapshot = {**snapshot, "findings": page, "next": end if end < len(rows) else None}
                        if offset:
                            snapshot["rules"] = {}
                    visible = apply_suppressions(svc, snapshot)["findings"]
                    return 200, "application/json", json.dumps({
                        **snapshot, "cis_scan": svc.store.get_json(CIS_SCAN_SNAPSHOT) or snapshot.get("cis_scan"), "findings": [
                            {key: row.get(key) for key in ("key", "status", "state", "firstSeen", "lastSeen", *OVERVIEW_FIELDS)}
                            for row in visible if row["status"] == "OPEN"
                        ],
                    }, separators=(",", ":"))
            except Exception:
                log.exception("could not read the findings overview snapshot")
            return 503, "application/json", json.dumps({"error": "Findings snapshot is unavailable."})
        if part == "activity-settings":
            from .activity import read_policy
            doc = svc.config_store.get_json(svc.config_object) or {}
            policy, _ = read_policy(svc.config_store)
            return 200, "application/json", json.dumps({
                "ignore_fields": (doc.get("change_tracking") or {}).get("activity_ignore_fields") or [],
                **policy,
            })
        if part == "suppressed-findings" and getattr(svc.store, "current_findings_ready", False):
            return 200, "application/json", json.dumps(suppressed_current_findings(svc, history_days, q.get("view", ["SUPPRESSED"])[0]), default=str)
        if part in ("finding-evidence", "finding-checks"):
            if not include_policy_statements:
                return 404, "application/json", json.dumps({"error": "Unknown data section."})
            try:
                key = q.get("key", [""])[0]
                if "key64" in q:
                    token = q["key64"][0]
                    if len(token) > 5500 or not re.fullmatch(r"[A-Za-z0-9_-]+", token):
                        raise ValueError("Invalid finding identifier.")
                    key = base64.b64decode(token + "=" * (-len(token) % 4), altchars=b"-_", validate=True).decode("utf-8")
                if part == "finding-checks":
                    if not getattr(svc.store, "current_findings_ready", False):
                        return 404, "application/json", json.dumps({"error": "Scan timeline is unavailable."})
                    data = finding_checks(svc.store, key, q.get("before", [""])[0])
                    return 200, "application/json", json.dumps(data, default=str)
                data = finding_evidence(svc.store, q.get("source", [""])[0], key,
                                        q.get("resolved", [""])[0] == "1", getattr(svc, "archive", None), q.get("at", [None])[0])
                return 200, "application/json", json.dumps({"evidence": data}, default=str)
            except ValueError as e:
                return 400, "application/json", json.dumps({"error": str(e)})
            except Exception:
                log.exception("finding evidence lookup failed")
                return 502, "application/json", json.dumps({"error": "Scan evidence is unavailable."})
        if part == "indexed-findings" and getattr(svc, "v3_reader", None):
            from .v3_reader import to_current
            try:
                filters = {field: q[field][0] for field in ("rule", "compartment", "severity", "status") if field in q}
                if any(len(v) > 512 for v in filters.values()) or filters.get("status", "OPEN") not in ("OPEN", "RESOLVED"):
                    raise ValueError("Invalid finding filter.")
                rows, token = svc.v3_reader.repos.findings.list(svc.v3_reader.tid, **filters, confirmed_open=True,
                    cursor=q.get("after", [None])[0], limit=50)
                result = [{"key": row["fkey"], "status": to_current(row)["status"], "severity": row["severity"],
                           "rule": row["rule_id"], "name": (row.get("summary") or {}).get("resource_name"),
                           "compartment": (row.get("summary") or {}).get("compartment_path")} for row in rows]
                return 200, "application/json", json.dumps({"rows": result, "after": token})
            except ValueError as e:
                return 400, "application/json", json.dumps({"error": str(e)})
        if part == "findings" and q.get("history") == ["1"]:
            try:
                if q.get("current") == ["1"] and getattr(svc.store, "current_findings_ready", False):
                    if "key" in q:
                        key = q["key"][0]
                        if len(key) > 1024:
                            raise ValueError("Invalid finding key.")
                        row = svc.store.current_finding(key)
                        if row is None:
                            return 404, "application/json", json.dumps({"error": "This finding is no longer retained."})
                        manual = read_manual_states(svc).get(key)
                        page = {"current": [row], "manual": {key: manual} if manual else {}, "rules": rule_info(svc, {})}
                    elif "resource" in q and getattr(svc, "v3_reader", None):
                        resource = q["resource"][0]
                        after = q.get("after", [""])[0]
                        if len(resource) > 512 or not re.fullmatch(r"ocid1\.[a-zA-Z0-9._-]+", resource) or len(after) > 128:
                            raise ValueError("Invalid resource lookup.")
                        rows, cursor = svc.store.resource_findings(resource, after)
                        if history_days:
                            lower = datetime.now(timezone.utc).date() - timedelta(days=history_days - 1)
                            rows = [row for row in rows if (row.get("lastSeen") or "")[:10] >= lower.isoformat()]
                        manual = read_manual_states(svc, allow_cache=True) if rows else {}
                        rules = rule_info(svc, {}) if not after and (rows or cursor) else {}
                        if rules and not cursor:
                            wanted = {row["metadata"]["rule_id"] for row in rows}
                            rules = {rid:definition for rid,definition in rules.items() if rid in wanted}
                        page = {"current": rows, "rules": rules,
                                "manual": {row["key"]: manual[row["key"]] for row in rows if row["key"] in manual},
                                "next": {"after": cursor} if cursor else None}
                    elif q.get("search") == ["1"] and hasattr(svc.store, "search_current_findings"):
                        page = search_current_findings(svc, history_days, q, include_policy_statements)
                    else:
                        page = current_findings(svc, history_days, q)
                else:
                    offset = int(q["offset"][0]) if "offset" in q else None
                    page = findings_history_page(svc, history_days, q.get("anchor", [""])[0],
                                                 q.get("after", [""])[0], offset)
                if not include_policy_statements:
                    for finding_key, source in page.get("manual", {}).items():
                        item = page["manual"][finding_key] = dict(source)
                        for key in ("owner", "ticket"):
                            item.pop(key, None)
                        if "history" in item:
                            item["history"] = [h for h in item["history"] if h.get("action") != "updated ownership"]
                return 200, "application/json", json.dumps(page, default=str, separators=(",", ":"))
            except ValueError as e:
                return 400, "application/json", json.dumps({"error": str(e)})
            except Exception:
                log.exception("findings history page failed")
                return 502, "application/json", json.dumps({"error": "Findings history could not be loaded. Refresh to retry."})
        if part == "report-causes":
            if not include_policy_statements:
                return 404, "application/json", json.dumps({"error": "Unknown data section."})
            from .audit_report import possible_causes
            try:
                payload = json.loads((q.get("findings") or ["[]"])[0])
                return 200, "application/json", json.dumps(possible_causes(svc, {"findings": payload}))
            except ValueError as e:
                return 400, "application/json", json.dumps({"error": str(e)})
            except Exception:
                log.exception("report change lookup failed")
                return 502, "application/json", json.dumps({"error": "Change history is unavailable."})
        if part in ("findings", "changes", "activity"):
            try:
                cursor = max(0, int((q.get("cursor") or ["0"])[0]))
                limit = max(1, min(2000, int((q.get("limit") or [str(CHUNK)])[0])))
            except ValueError:
                cursor, limit = 0, CHUNK
            try:
                bounds = None
                if "start" in q or "end" in q:
                    start, end = q.get("start", [""])[0], q.get("end", [""])[0]
                    if not all(x.isascii() and x.isdecimal() and len(x) <= 15 for x in (start, end)) or int(start) >= int(end):
                        raise ValueError("Enter valid start and end times in chronological order.")
                    bounds = (int(start), int(end))
                return 200, "application/json", part_response(svc, part, history_days if part in ("changes", "activity") else days,
                                                               cursor, limit, include_policy_statements,
                                                               q.get("after", [""])[0], q.get("by", ["time"])[0],
                                                               q.get("value", [None])[0], bounds).decode()
            except ValueError as e:
                return 400, "application/json", json.dumps({"error": str(e)})
            except Exception as e:  # noqa: BLE001
                log.exception("viewer part %s failed", part)
                code = getattr(e, "code", "") or getattr(e, "status", "")
                return 500, "application/json", json.dumps({"error": f"{type(e).__name__} {code}: {str(e)[:400]}"})
        try:
            return 200, "application/json", data_response(svc, days, include_policy_statements).decode()
        except Exception as e:  # noqa: BLE001 - show the cause in the page instead of an opaque 502
            log.exception("viewer data failed")
            code = getattr(e, "code", "") or getattr(e, "status", "")
            return 500, "application/json", json.dumps({"error": f"{type(e).__name__} {code}: {str(e)[:400]}"})
    settings = json.dumps(_capabilities(svc, path)).replace("<", "\\u003c")
    bootstrap = f'<script type="application/json" id="compass-capabilities">{settings}</script>'
    return 200, "text/html; charset=utf-8", _page().replace("<head>", "<head>" + bootstrap, 1)
