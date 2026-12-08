"""Read-only evidence for the authenticated audit report."""
from calendar import monthrange
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, time, timedelta, timezone
import hashlib
import json
import logging
import re

from . import report_archive, status
from .changes import parse_ts
from .collectors import REGISTRY
from .finding_state import suppression_expired
from .ruleset import RuleSet
from .viewer import run_time

MAX_FINDING_FILES = 160
MAX_AUDIT_FILES = 250
MAX_FINDINGS = 5000
MAX_PAYLOAD_BYTES = 4_000_000
log = logging.getLogger(__name__)


def _window(start_date=None, end_date=None):
    now = datetime.now(timezone.utc)
    if start_date is None and end_date is None:
        year, month = divmod(now.year * 12 + now.month - 7, 12)
        first = date(year, month + 1, min(now.day, monthrange(year, month + 1)[1]))
        last = now.date()
    else:
        if not all(isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value)
                   for value in (start_date, end_date)):
            raise ValueError("Choose a start date and an end date.")
        try:
            first, last = date.fromisoformat(start_date), date.fromisoformat(end_date)
        except ValueError as exc:
            raise ValueError("Choose valid report dates.") from exc
    if first > last or last > now.date():
        raise ValueError("The start date must come before or on the end date, and the end date cannot be in the future.")
    start = datetime.combine(first, time.min, timezone.utc)
    end = min(datetime.combine(last, time.max, timezone.utc), now)
    months = [f"{n // 12:04d}-{n % 12 + 1:02d}"
              for n in range(first.year * 12 + first.month - 1, last.year * 12 + last.month)]
    return start, end, months


def report_window(params):
    if "start_date" in params or "end_date" in params:
        return _window(params.get("start_date", ""), params.get("end_date", ""))
    return _window()


def snapshot(svc, doc, params):
    start, end, months = report_window(params)
    deployment = status._deployment(svc) or {}
    last_full = svc.store.get_json(status.LAST_FULL) or {}
    run = last_full.get("run_id")
    manifest, run_doc = {}, {}
    if run:
        manifest = svc.store.get_json(f"runs/{run}/manifest.json") or {}
        run_doc = svc.store.get_json(f"runs/{run}/config.json") or {}
        finished = len(svc.store.list(f"summaries/{status._part(run)}/run={run}/"))
        last_full["workers_finished"] = finished
    settings = doc.get("settings") or {}
    rules = RuleSet(doc)
    return {
        "start": start.isoformat(), "end": end.isoformat(), "months": months,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "schedule": deployment.get("schedule"), "home_region": deployment.get("region"),
        "last_full": last_full, "regions": manifest.get("regions", []),
        "last_rules": manifest.get("rules", []), "last_saved_checks": run_doc.get("rules", []),
        "last_types": sorted({p["resource_type"] for p in manifest.get("plan", []) if p.get("resource_type")}),
        "last_event": (svc.store.get_json(status.EVENT_FN) or {}).get("at"),
        "tracked_types": list(rules.tracking.resource_types) if rules.tracking.enabled else [],
        "configured_regions": settings.get("regions") or ["All eligible regions"],
        "tracked_scope": {"regions": list(rules.tracking.regions), **((doc.get("change_tracking") or {}).get("scope") or {})},
        "rules": doc.get("rules", []),
        "alerts": (doc.get("change_tracking") or {}).get("watch", []),
        "tracking_enabled": rules.tracking.enabled,
    }


def _balanced(names, limit):
    if len(names) <= limit:
        return names
    # Include the whole month in the sample instead of silently dropping its earlier days.
    return [names[i * (len(names) - 1) // (limit - 1)] for i in range(limit)]


def _manual_at_cutoff(item, end):
    actions = {"suppressed": "SUPPRESSED", "marked resolved": "RESOLVED",
               "suppression removed": "CLEARED", "reopened by hand": "CLEARED"}
    selected = None
    for entry in item.get("history", []):
        at, state = parse_ts(entry.get("at")), actions.get(entry.get("action"))
        if at and at <= end and state and (selected is None or at >= selected[0]):
            selected = (at, state, entry)
    current = parse_ts(item.get("at"))
    if current and current <= end and (selected is None or current >= selected[0]):
        selected = (current, item.get("state", "SUPPRESSED"), item)
    if selected is None:
        return {}
    at, state, details = selected
    if state == "SUPPRESSED" and suppression_expired(details, end.date()):
        return {}
    if state not in ("SUPPRESSED", "RESOLVED"):
        return {}
    return {"manual_status": state, "manual_at": at.isoformat(), "manual_reason": details.get("reason")}


def _daily_config_names(store, month, start, end):
    latest = {}
    for prefix in store.list_groups("runs/" + month.replace("-", "")):
        name = prefix.removeprefix("runs/").rstrip("/")
        if not re.fullmatch(r"\d{8}T\d{6}Z-[A-Za-z0-9_-]+", name):
            continue
        stamp = datetime.strptime(name[:16], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        if start <= stamp <= end and name > latest.get(stamp.date(), ""):
            latest[stamp.date()] = name
    return [f"runs/{name}/config.json" for name in latest.values()]


def _finding_page(store, month, start, end, cursor):
    """Select a bounded part of a compacted day, or page through its original files."""
    prefix = "findings/dt="
    lower, upper = start.date().isoformat(), end.date().isoformat()
    month_prefix = prefix + month

    def next_day(after=""):
        indexed_days = getattr(store, "indexed_finding_days", None)
        groups = indexed_days(start.date(), end.date()) if indexed_days else None
        if groups is None:
            groups = store.list_groups(month_prefix)
        days = [group[len(prefix):].rstrip("/") for group in groups]
        return min((day for day in days if lower <= day <= upper and day > after), default=None)

    def after_day(day):
        next_date = next_day(day)
        return f"day={next_date}" if next_date else None

    raw_cursor, generation, part = None, None, 0
    if cursor is None:
        day = next_day()
        if day is None:
            return [], None, None
    elif isinstance(cursor, str) and len(cursor) <= 800:
        token = re.fullmatch(r"(?:day|gzip)=(\d{4}-\d\d-\d\d)(?::([a-f0-9]{64}):(\d{1,7}))?", cursor)
        if token and (cursor.startswith("gzip=") == bool(token[2])):
            day, generation = token[1], token[2]
            part = int(token[3] or 0)
        elif cursor.startswith(month_prefix) and cursor[len(prefix) + 10:len(prefix) + 11] == "/":
            day, raw_cursor = cursor[len(prefix):len(prefix) + 10], cursor
        else:
            raise ValueError("Invalid evidence cursor.")
    else:
        raise ValueError("Invalid evidence cursor.")
    if not re.fullmatch(r"\d{4}-\d\d-\d\d", day) or not day.startswith(month + "-") or not lower <= day <= upper:
        raise ValueError("Invalid evidence cursor.")
    if raw_cursor is None and day < datetime.now(timezone.utc).date().isoformat():
        try:
            index = report_archive.manifest(store, day) if generation else report_archive.current_manifest(store, day)
            if index and (generation is None or index["fingerprint"] == generation):
                compact = report_archive.read_part(store, day, index, part)
                next_cursor = (f"gzip={day}:{index['fingerprint']}:{part + 1}"
                               if part + 1 < len(index["parts"]) else after_day(day))
                return [], compact, next_cursor
        except Exception:
            log.warning("Falling back to original findings for %s", day, exc_info=True)
    names, next_cursor = store.list_page(report_archive.raw_prefix(day), raw_cursor, MAX_FINDING_FILES)
    return [name for name in names if name.endswith(".jsonl")], None, next_cursor or after_day(day)


def evidence(svc, payload):
    from .admin import read_suppressions

    if not isinstance(payload, dict):
        raise ValueError("Choose a month in the report window.")
    start, end, months = report_window(payload)
    month = payload.get("month")
    if month not in months:
        raise ValueError("Choose a month in the report window.")
    cursor = payload.get("cursor")
    finding_sample, compact, next_cursor = _finding_page(svc.store, month, start, end, cursor)
    scan_days = []
    if not cursor:
        scan_days = [p.removeprefix("summaries/dt=").rstrip("/") for p in svc.store.list_groups(f"summaries/dt={month}")]
        scan_days = [day for day in scan_days if start.date().isoformat() <= day <= end.date().isoformat()]
    audit = getattr(svc, "audit_store", None)
    first_audit_day, last_audit_day = (stamp.strftime("%Y/%m/%d") for stamp in (start, end))
    audit_names = sorted(n for n in audit.list(f"audit/{month.replace('-', '/')}/")
                         if first_audit_day <= n[6:16] <= last_audit_day and n.endswith(".json")) if audit and not cursor else []
    configs = _daily_config_names(svc.store, month, start, end) if not cursor else []
    findings, changes, control_states = {}, [], {}
    saved_states, _ = read_suppressions(svc)
    manual_states = {key: _manual_at_cutoff(item, end) for key, item in saved_states.items() if isinstance(item, dict)}
    errors = 0
    def read(name, store, parse):
        try:
            raw = store.get(name)
            return list(parse(raw)) if raw is not None else None
        except Exception:
            return None

    audit_sample = _balanced(audit_names, MAX_AUDIT_FILES)
    truncated = False
    with ThreadPoolExecutor(max_workers=16) as pool:
        sources = [compact] if compact is not None else pool.map(
            lambda name: read(name, svc.store, report_archive.rows), finding_sample)
        for rows in sources:
            if rows is None:
                errors += 1
                continue
            for row in rows:
                first, resolved = parse_ts(row.get("first_seen")), parse_ts(row.get("resolved_at"))
                first_in_window = first and start <= first <= end
                resolved_in_window = resolved and start <= resolved <= end
                manual = manual_states.get(row.get("key")) or {}
                if not (first_in_window or resolved_in_window or (manual.get("manual_at") or "") >= start.isoformat()) or not row.get("key") or not first or first > end:
                    continue
                key = (row["key"], first.isoformat())
                if key not in findings and len(findings) >= MAX_FINDINGS:
                    truncated = True
                    continue
                item = findings.setdefault(key, {k: row.get(k) for k in
                    ("key", "rule_id", "rule_name", "resource_id", "resource_name", "resource_type", "severity", "region", "compartment_path")})
                item["first_seen"] = first.isoformat()
                item["prior_window"] = first < start
                if manual:
                    item.update(manual)
                if resolved_in_window:
                    item["resolved_at"] = resolved.isoformat()
                if not resolved:
                    last = max(parse_ts(run_time(row.get("run_id"))) or first, first)
                    if start <= last <= end:
                        item["last_detected"] = max(item.get("last_detected", ""), last.isoformat())

        for rows in pool.map(lambda name: read(name, audit, lambda raw: (json.loads(raw),)), audit_sample):
            if rows is None:
                errors += 1
                continue
            for entry in rows:
                at = parse_ts(entry.get("at"))
                if not at or not start <= at <= end:
                    continue
                for change in entry.get("changes") or []:
                    if change.get("kind") not in ("rule", "change alert"):
                        continue
                    op = change.get("op")
                    if op in ("added", "removed") or "enabled" in (change.get("fields") or []):
                        after = change.get("after")
                        changes.append({"at": at.isoformat(), "id": change.get("id"), "op": op, "by": entry.get("by"),
                                        "enabled": after.get("enabled", True) if isinstance(after, dict) and op != "removed" else None})
        for rows in pool.map(lambda name: read(name, svc.store, lambda raw: (json.loads(raw),)), configs):
            if rows is None:
                errors += 1
                continue
            config = rows[0]
            tracking = config.get("change_tracking") or {}
            for kind, collection, active in (("rule", config.get("rules") or [], True),
                                             ("alert", tracking.get("watch") or [], tracking.get("enabled", True))):
                for item in collection:
                    count = control_states.setdefault(f"{kind}:{item['id']}", {"seen": 0, "enabled": 0})
                    count["seen"] += 1
                    count["enabled"] += int(active and item.get("enabled", True))
    # Keep a single response below the Functions transport limit.
    rows = list(findings.values())
    while len(json.dumps(rows).encode()) > MAX_PAYLOAD_BYTES:
        rows = rows[:len(rows) // 2]
        truncated = True
    return {"month": month, "scan_days": scan_days, "findings": rows, "changes": changes,
            "next": next_cursor, "control_states": control_states,
            "finding_files_read": 1 if compact is not None else len(finding_sample),
            "audit_files": len(audit_names), "audit_sampled": not audit or len(audit_sample) < len(audit_names),
            "partial": truncated, "read_errors": errors}


def possible_causes(svc, payload):
    records = payload.get("findings") if isinstance(payload, dict) else None
    if not isinstance(records, list) or len(records) > 25:
        raise ValueError("Choose up to 25 findings.")
    if not svc.history_store:
        return {"matches": []}

    def match(item):
        if not isinstance(item, dict):
            return None
        resource, kind, first = item.get("resource_id"), item.get("resource_type"), parse_ts(item.get("first_seen"))
        if not isinstance(resource, str) or not isinstance(kind, str) or kind not in REGISTRY or not first:
            return None
        digest = hashlib.sha1(resource.encode()).hexdigest()[:16]
        store = svc.history_store
        prefix = f"changes/type={kind}/res={digest}/"
        earliest = first - timedelta(hours=24)
        if getattr(store, "index_ready", False) and callable(getattr(store, "resource_documents", None)):
            from .nosql_store import RESOURCE_OCID
            indexed = {name for name in store.resource_documents(resource, earliest.date(), first.date())
                       if name.startswith(prefix) and name.endswith(".json")} if RESOURCE_OCID.fullmatch(resource) else None
        else:
            indexed = None
        suffix = "__attribution.json"
        if not indexed:
            names = {name for name in store.list(prefix) if name.endswith(".json")}
            bases = sorted(name for name in names if not name.endswith(suffix))[-16:]
        else:
            names = indexed
            bases = sorted({name.removesuffix(suffix) + ".json" if name.endswith(suffix) else name for name in names})
        best, at = None, None
        for name in bases:
            rec = store.get_json(name) or {}
            if rec.get("kind") != "change" or rec.get("operation") not in ("CREATED", "CHANGED"):
                continue
            addendum = name.removesuffix(".json") + suffix
            matched = (store.get_json(addendum) or {}) if addendum in names or (
                indexed and rec.get("time_source") != "audit") else {}
            if matched.get("kind") == "attribution" and matched.get("change_id") == rec.get("change_id"):
                rec = {**rec, **{key: matched.get(key) for key in ("changed_at", "time_source", "actor", "audit_events")}}
            stamp = parse_ts(rec.get("changed_at"))
            if not stamp or not earliest <= stamp <= first or (at and stamp <= at):
                continue
            best, at = rec, stamp
        if not best:
            return None
        actor = best.get("actor") or {}
        return {"resource_id": resource, "resource_type": kind, "first_seen": first.isoformat(), "at": at.isoformat(),
                "operation": best.get("operation"), "time_source": best.get("time_source"),
                "actor": actor.get("principal_name") or actor.get("principal_id"),
                "operations": [e.get("event_name") for e in best.get("audit_events") or [] if e.get("event_name")],
                "fields": list(dict.fromkeys(d.get("path") for d in best.get("diff") or [] if d.get("path")))[:8]}

    with ThreadPoolExecutor(max_workers=6) as pool:
        return {"matches": [value for value in pool.map(match, records) if value]}
