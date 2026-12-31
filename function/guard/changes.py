"""Configuration change recording.

Every scan compares each tracked resource with the configuration recorded last time. A difference
becomes an immutable *change record* in the WORM history bucket:

    CREATED   first seen after tracking started (or its creation time is after tracking started)
    CHANGED   configuration differs; the record holds the full new configuration and a structured diff
    DELETED   was recorded before and is gone now; the record holds the last known configuration
    BASELINE  first sighting when tracking began (stored in one file per compartment, never alerted)

The time of a change is taken from the OCI Audit event for the resource when one can be found
(who, from where, exactly when); otherwise it is the time the scan ran. A change that could not be
attributed yet is retried on later scans and, if audit then has it, a separate attribution record is
appended (records are never rewritten).

OCI cannot combine retention rules with object versioning, so history is versioned by key instead:
one object per change, named <seq>__<change_id>, written with If-None-Match so nothing is ever
overwritten, and chained by prev_change_id / before_hash / after_hash.

Working state (the latest configuration per compartment) lives in the normal findings bucket under
config/. It is a cache: the WORM bucket is the record.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import re
import logging
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import oci

CHANGE_SUPPRESSIONS = "change-suppressions.json"


def read_change_suppressions(store):
    raw, etag = store.get_with_etag(CHANGE_SUPPRESSIONS)
    return (json.loads(raw).get("items", {}) if raw else {}), etag

from .conditions import evaluate
from . import status
from .findings import rule_tag
from .ruleset import SEV_RANK

log = logging.getLogger("guard.changes")

SCHEMA_VERSION = 1
MUTATING = {"POST", "PUT", "PATCH", "DELETE"}
MAX_AUDIT_EVENTS_PER_RECORD = 10
MAX_AUDIT_LOOKBACK = timedelta(days=364)   # Audit keeps 365 days


# --------------------------------------------------------------------------- canonical form and diff
def canon(o):
    """Order-insensitive canonical form: dicts sorted by key, lists sorted by content."""
    if isinstance(o, dict):
        return {k: canon(v) for k, v in sorted(o.items())}
    if isinstance(o, list):
        return sorted((canon(x) for x in o), key=lambda x: json.dumps(x, sort_keys=True, default=str))
    return o


def snapshot_fields(resource, ignore):
    # Keep lifecycle, creation time and user-defined tag keys as evidence.
    metadata = {"etag", "time_updated", "freeform_tags_hash"}
    return strip({key: value for key, value in resource.items() if key not in metadata}, ignore)


def digest(o) -> str:
    return hashlib.sha256(json.dumps(canon(o), sort_keys=True, separators=(",", ":"),
                                     default=str).encode()).hexdigest()


def glob(path: str, pattern: str) -> bool:
    """fnmatch where '[]' (list element) is literal."""
    return fnmatch.fnmatchcase(path.replace("[]", "#"), pattern.replace("[]", "#"))


def strip(o, patterns, prefix: str = ""):
    """Drop ignored attributes (match on dotted path or bare key; list elements are 'name[]')."""
    if isinstance(o, dict):
        out = {}
        for k, v in o.items():
            path = f"{prefix}.{k}" if prefix else k
            if any(glob(path, p) or glob(k, p) for p in patterns):
                continue
            out[k] = strip(v, patterns, path)
        return out
    if isinstance(o, list):
        return [strip(x, patterns, prefix + "[]") for x in o]
    return o


def _key(o) -> str:
    return json.dumps(canon(o), sort_keys=True, separators=(",", ":"), default=str)


def diff_docs(before, after, path: str = "") -> list[dict]:
    """Structured diff. Lists are unordered: elements are added/removed, never 'moved'."""
    out: list[dict] = []
    if isinstance(before, dict) and isinstance(after, dict):
        for k in sorted(set(before) | set(after)):
            p = f"{path}.{k}" if path else k
            if k not in before:
                out.append({"path": p, "op": "added", "after": after[k]})
            elif k not in after:
                out.append({"path": p, "op": "removed", "before": before[k]})
            else:
                out.extend(diff_docs(before[k], after[k], p))
    elif isinstance(before, list) and isinstance(after, list):
        cb, ca = Counter(_key(x) for x in before), Counter(_key(x) for x in after)
        originals = {_key(x): x for x in before + after}
        for k, n in sorted((ca - cb).items()):
            out.extend({"path": f"{path}[]", "op": "added", "after": originals[k]} for _ in range(n))
        for k, n in sorted((cb - ca).items()):
            out.extend({"path": f"{path}[]", "op": "removed", "before": originals[k]} for _ in range(n))
    elif canon(before) != canon(after):
        out.append({"path": path or "<root>", "op": "changed", "before": before, "after": after})
    return out


def audit_field_diff(before, after):
    """Keep exact field paths and exclude credential values from Activity evidence."""
    def protect(value):
        if isinstance(value, dict):
            return {key: "[hidden]" if sensitive.search(key) else protect(child) for key, child in value.items()}
        if isinstance(value, list):
            return [protect(child) for child in value]
        return value

    sensitive = re.compile(r"password|passphrase|secret|credential|token|private.?key|authorization|cookie", re.I)
    result = []
    for row in diff_docs(before, after):
        path = row["path"].removesuffix("[]")
        if sensitive.search(path):
            result.append({"path": path, "op": row["op"], "values_hidden": True})
        else:
            result.append({**row, "path": path, **{k: protect(row[k]) for k in ("before", "after") if k in row}})
    return result


# --------------------------------------------------------------------------- time helpers
def parse_ts(v) -> datetime | None:
    if v is None or v == "":
        return None
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def iso(d: datetime) -> str:
    return d.astimezone(timezone.utc).isoformat(timespec="seconds")


def run_time(run_id: str) -> datetime:
    """Start time of the run, from its id (20261110T120000Z-ab12). Stable across retries."""
    try:
        return datetime.strptime(run_id[:16], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


# --------------------------------------------------------------------------- audit lookup
def normalize_event(e) -> dict:
    d = e.data
    ident, req, resp = d.identity, d.request, d.response
    return {
        "event_id": e.event_id, "event_time": iso(parse_ts(e.event_time)) if e.event_time else None,
        "event_type": e.event_type, "event_name": d.event_name,
        "resource_id": d.resource_id, "resource_name": d.resource_name,
        "action": getattr(req, "action", None), "path": getattr(req, "path", None),
        "request_id": getattr(req, "id", None), "status": getattr(resp, "status", None),
        "actor": {
            "principal_name": getattr(ident, "principal_name", None),
            "principal_id": getattr(ident, "principal_id", None),
            "auth_type": getattr(ident, "auth_type", None),
            "caller_name": getattr(ident, "caller_name", None),
            "ip_address": getattr(ident, "ip_address", None),
            "user_agent": getattr(ident, "user_agent", None),
        },
    }


def _succeeded(status) -> bool:
    try:
        return int(status) < 400
    except (TypeError, ValueError):
        return True


class AuditSource:
    """Reads OCI Audit events for one compartment. Needs: read audit-events in tenancy."""

    def __init__(self, ctx):
        self.ctx = ctx

    def fetch(self, region: str, compartment_id: str, start: datetime, end: datetime,
              deadline: float | None = None, max_pages: int = 40) -> tuple[list[dict], bool]:
        """Returns (successful mutating events, truncated)."""
        client = self.ctx.client(oci.audit.AuditClient, region)
        events: list[dict] = []
        page, pages = None, 0
        while True:
            resp = client.list_events(compartment_id, start, end, **({"page": page} if page else {}))
            for e in resp.data:
                n = normalize_event(e)
                if n["action"] in MUTATING and _succeeded(n["status"]):
                    events.append(n)
            pages += 1
            page = resp.next_page
            if not page:
                return events, False
            if pages >= max_pages or (deadline and time.time() > deadline):
                return events, True


class EventIndex:
    """Audit events by resource ID, with an optional fallback for indirect membership changes."""

    def __init__(self, events: list[dict], broad: list[dict] | None = None):
        self.by_resource: dict[str, list[dict]] = defaultdict(list)
        self.anonymous: list[dict] = []
        self.broad = list(broad or [])
        for e in sorted(events, key=lambda x: x.get("event_time") or ""):
            (self.by_resource[e["resource_id"]] if e.get("resource_id") else self.anonymous).append(e)

    def match(self, rid: str, since: datetime, op: str, allow_broad: bool = False) -> list[dict]:
        def eligible(events):
            found = {}
            for event in events:
                stamp = parse_ts(event.get("event_time"))
                if not stamp or stamp < since or not _succeeded(event.get("status")):
                    continue
                action = (event.get("action") or "").upper()
                name = (event.get("event_name") or "").lower()
                if op == "DELETED" and action != "DELETE":
                    continue
                if op == "CREATED" and not (action in ("POST", "PUT") and (
                    name.startswith(("create", "launch", "clone", "import")) or str(event.get("status")) == "201"
                    or (action == "POST" and not name)
                )):
                    continue
                key = event.get("event_id") or (event.get("request_id"), stamp, name, action, event.get("path"))
                found.setdefault(key, (stamp, event))
            return [event for _, event in sorted(found.values(), key=lambda entry: entry[0])]

        matches = eligible(self.by_resource.get(rid, []))
        if not matches:
            matches = eligible(event for event in self.anonymous if rid in re.split(r"[/,?#=&]", event.get("path") or ""))
        if not matches and op == "CHANGED" and allow_broad:
            matches = eligible(self.broad)
        return matches


def _compact(e: dict) -> dict:
    return {k: e.get(k) for k in ("event_id", "event_time", "event_name", "action", "request_id")} | {
        "principal_name": (e.get("actor") or {}).get("principal_name")}


# --------------------------------------------------------------------------- watches
def _when_ok(cond: dict, d: dict) -> bool:
    if d["op"] == "changed":
        ctx = {"before": d.get("before"), "after": d.get("after"), "value": d.get("after")}
    else:
        el = d.get("after") if d["op"] == "added" else d.get("before")
        ctx = dict(el) if isinstance(el, dict) else {"value": el}
    ctx["_path"], ctx["_op"] = d["path"], d["op"]
    return bool(evaluate(cond, ctx))


def watch_hits(w, rec: dict) -> list[dict]:
    """The parts of one change record that a watch matches (operation, path and extra condition only;
    the caller applies the watch's resource type and compartment scope). Also used by the admin screen's test."""
    op, hits = rec["operation"], []
    if op in ("CREATED", "DELETED"):
        if op.lower() in w.operations:
            cfg = rec.get("config") if op == "CREATED" else rec.get("last_config")
            if not w.when or evaluate(w.when, cfg or {}):
                hits.append({"path": "*", "op": op.lower()})
        return hits
    for d in rec.get("diff", []):
        if d["op"] not in w.operations:
            continue
        if w.paths and not any(glob(d["path"], p) for p in w.paths):
            continue
        if w.when and not _when_ok(w.when, d):
            continue
        hits.append(d)
    return hits


def _short(v, n: int = 220) -> str:
    s = json.dumps(v, default=str, separators=(",", ":"))
    return s if len(s) <= n else s[: n - 3] + "..."


def fmt_entry(d: dict) -> str:
    if d["op"] == "added":
        return f"+ {d['path']}: {_short(d.get('after'))}"
    if d["op"] == "removed":
        return f"- {d['path']}: {_short(d.get('before'))}"
    if d["op"] == "created":
        return "+ resource created"
    if d["op"] == "deleted":
        return "- resource deleted"
    return f"~ {d['path']}: {_short(d.get('before'))} -> {_short(d.get('after'))}"


def format_change_notification(region: str, rtype: str, run_id: str, items: list[tuple[dict, dict]],
                               limit: int, history_uri) -> tuple[str, str]:
    """items: [(record, severity-bearing match summary)] for one topic."""
    sev = lambda it: SEV_RANK[it[1]["severity"]]  # noqa: E731
    worst = max(items, key=sev)[1]["severity"]
    title = f"[{worst}] OCI Config Guard {rule_tag(m['watch_id'] for _, m in items)}: {len(items)} configuration change(s) ({region}/{rtype})"
    lines = [f"OCI Config Guard - {len(items)} configuration change(s)",
             f"Region: {region} | Resource type: {rtype} | Run: {run_id}", ""]
    for rec, m in sorted(items, key=lambda it: (-sev(it), it[0]["resource"].get("name") or ""))[:limit]:
        r = rec["resource"]
        actor = rec.get("actor") or {}
        who = actor.get("principal_name") or "unknown (no audit event found)"
        if actor.get("ip_address"):
            who += f" from {actor['ip_address']}"
        lines += [f"[{m['severity']}] {m['watch_id']} - {m['name']}",
                  f"  resource:    {r.get('name')} ({r['id']})",
                  f"  compartment: {r.get('compartment_path')}",
                  f"  operation:   {rec['operation']}",
                  f"  changed at:  {rec['changed_at']} (source: {rec['time_source']})",
                  f"  changed by:  {who}"]
        shown = m["matches"] if m["matches"] else rec["diff"]
        for d in shown[:5]:
            lines.append(f"  change:      {fmt_entry(d)}")
        if len(shown) > 5:
            lines.append(f"  ... {len(shown) - 5} more change(s) in the record")
        from .findings import portal_link
        if link := portal_link("change", rec["_key"]):
            lines.append(f"  Open change: {link}")
        lines += [f"  record:      {history_uri(rec['_key'])}", ""]
    if len(items) > limit:
        lines.append(f"... and {len(items) - limit} more change(s); see the history bucket.")
    return title, "\n".join(lines)


# --------------------------------------------------------------------------- recorder
class ChangeRecorder:
    def __init__(self, svc, ruleset, tree, run_id: str, region: str, rtype: str, deadline: float | None):
        self.svc, self.rs, self.tree, self.t = svc, ruleset, tree, ruleset.tracking
        self.run_id, self.region, self.rtype, self.deadline = run_id, region, rtype, deadline
        self.detected = run_time(run_id)
        self.detected_iso = iso(self.detected)
        self.margin = timedelta(minutes=self.t.audit_margin_minutes)
        self.started: str | None = None
        self.stats: Counter = Counter()
        self.audit_issues = []
        self.preset_index: EventIndex | None = None
        self.launch_indexes: dict[tuple[str, datetime], EventIndex | None] = {}

    # ---- keys ----
    def _state_key(self, comp: str) -> str:
        return f"config/region={self.region}/type={self.rtype}/comp={comp}.json"

    def _started_key(self) -> str:
        return f"config/region={self.region}/type={self.rtype}/_started.json"

    def _record_key(self, rid: str, seq: int, change_id: str, suffix: str = "") -> str:
        res = hashlib.sha1(rid.encode()).hexdigest()[:16]
        return f"changes/type={self.rtype}/res={res}/{seq:010d}__{change_id}{suffix}.json"

    # ---- state ----
    def load_states(self, comps: list[str]) -> dict[str, dict | None]:
        marker = self.svc.store.get_json(self._started_key())
        self.started = (marker or {}).get("started_at")
        with ThreadPoolExecutor(max_workers=8) as ex:
            return dict(zip(comps, ex.map(lambda c: self.svc.store.get_json(self._state_key(c)), comps)))

    # ---- main ----
    def process(self, resources: list[dict], comps: list[str], errored: set[str],
                prior: dict[str, dict | None], only: set[str] | None = None,
                events: "EventIndex | None" = None, *, event_driven: bool = False,
                preserve: set[str] = frozenset()) -> dict:
        """Diff `resources` against the recorded state of `comps` and record the differences.

        only    event path: just these resource ids were looked at. Others keep their recorded state
                (a missing resource is a deletion only if it is in `only`).
        events  event path: audit events that explain the changes (replaces the Audit API lookup) and
        event_driven  keep the scan's bookkeeping intact even when the event has no caller.
        """
        self.preset_index = events
        event_driven = event_driven or events is not None or only is not None
        by_comp: dict[str, dict[str, dict]] = defaultdict(dict)
        for r in resources:
            # Same representation as the persisted state, so datetimes/tuples never look like changes.
            r = json.loads(json.dumps(r, default=str))
            by_comp[r["compartment_id"]][r["id"]] = r
        started_dt = parse_ts(self.started)
        records: list[dict] = []
        baselines: dict[str, list[dict]] = defaultdict(list)
        addenda: list[dict] = []
        new_state: dict[str, dict] = {}

        for comp in comps:
            if comp in errored:
                self.stats["compartments_skipped_errors"] += 1
                continue
            st = prior.get(comp)
            prev_items = (st or {}).get("items", {})
            since_default = parse_ts((st or {}).get("updated")) or started_dt or self.detected
            cur = by_comp.get(comp, {})
            items: dict[str, dict] = {}
            entries: list[tuple[dict, datetime]] = []     # records needing attribution

            for rid, res in cur.items():
                prev = prev_items.get(rid)
                if prev is None:
                    created = parse_ts(res.get("time_created"))
                    if created is None and event_driven and events is not None and started_dt is not None:
                        matches = events.match(rid, started_dt, "CREATED")
                        if matches:
                            created = parse_ts(matches[0]["event_time"])
                    late = st is not None or (started_dt is not None and created is not None and created > started_dt)
                    op = "CREATED" if late else "BASELINE"
                    rec = self._record(op, res, None, 1, None, [])
                    since = (created or since_default) if op == "CREATED" else since_default
                else:
                    d = diff_docs(snapshot_fields(prev["item"], self.t.ignore), snapshot_fields(res, self.t.ignore))
                    if not d:
                        items[rid] = {**prev, "item": res}      # keep the latest copy, no change
                        continue
                    rec = self._record("CHANGED", res, prev, prev["seq"] + 1, prev.get("last_change_id"), d)
                    since = since_default
                items[rid] = {"seq": rec["seq"], "last_change_id": rec["change_id"], "item": res,
                              "hash": rec["after_hash"]}
                if rec["operation"] == "BASELINE":
                    baselines[comp].append(rec)
                else:
                    records.append(rec)
                    entries.append((rec, since))

            for rid, prev in prev_items.items():
                if rid in cur:
                    continue
                if rid in preserve or (only is not None and rid not in only):
                    items[rid] = prev
                    continue
                rec = self._record("DELETED", None, prev, prev["seq"] + 1, prev.get("last_change_id"), [])
                records.append(rec)
                entries.append((rec, since_default))

            pending = self._attribute(comp, entries, (st or {}).get("pending", []), addenda)
            if items or pending or st is not None:
                if event_driven:
                    updated = (st or {}).get("updated") or self.started or self.detected_iso
                    run = (st or {}).get("run_id") or self.run_id
                else:
                    updated, run = self.detected_iso, self.run_id
                new_state[comp] = {"v": 1, "updated": updated, "run_id": run,
                                   "items": items, "pending": pending}

        for rec in records:
            rec["watch_matches"] = self._watch_matches(rec)
            sev = [SEV_RANK[m["severity"]] for m in rec["watch_matches"]]
            rec["severity"] = max(rec["watch_matches"], key=lambda m: SEV_RANK[m["severity"]])["severity"] if sev else None

        self._write(records, baselines, addenda)
        self._alert(records)

        for comp, state in new_state.items():
            self.svc.store.put_json(self._state_key(comp), state)
        if self.started is None and not event_driven:
            self.svc.store.put_json(self._started_key(), {"started_at": self.detected_iso, "run_id": self.run_id})

        self.stats["baseline"] = sum(len(v) for v in baselines.values())
        for rec in records:
            self.stats[rec["operation"].lower()] += 1
            self.stats["attributed_audit" if rec["time_source"] == "audit" else "attributed_scan"] += 1
        self.stats["attribution_records"] = len(addenda)
        return dict(self.stats, **({"audit_issues": self.audit_issues} if self.audit_issues else {}))

    # ---- record construction ----
    def _record(self, op: str, res: dict | None, prev: dict | None, seq: int, prev_change_id: str | None,
                diff: list[dict]) -> dict:
        base = res if res is not None else prev["item"]
        before_hash = prev.get("hash") if prev else None
        after_hash = digest(snapshot_fields(res, self.t.ignore)) if res is not None else None
        if before_hash is None and prev is not None:
            before_hash = digest(snapshot_fields(prev["item"], self.t.ignore))
        change_id = hashlib.sha1(f"{base['id']}|{seq}|{op}|{before_hash}|{after_hash}".encode()).hexdigest()[:24]
        rec = {
            "schema_version": SCHEMA_VERSION, "kind": "change", "change_id": change_id, "seq": seq,
            "operation": op,
            "resource": {k: base.get(k) for k in ("id", "name", "resource_type", "region",
                                                   "compartment_id", "compartment_path")},
            "detected_at": self.detected_iso, "run_id": self.run_id,
            "changed_at": self.detected_iso, "time_source": "scan", "actor": None, "audit_events": [],
            "diff": diff, "before_hash": before_hash, "after_hash": after_hash,
            "prev_change_id": prev_change_id, "config": res,
        }
        if op == "DELETED":
            rec["last_config"] = prev["item"]
        rec["_key"] = self._record_key(base["id"], seq, change_id)
        return rec

    # ---- audit attribution ----
    def _audit_issue(self, comp, operation, error):
        self.stats["audit_errors"] += 1
        if len(self.audit_issues) < 25:
            self.audit_issues.append({"compartment_id": comp, "operation": operation,
                                      "code": getattr(error, "code", None) or type(error).__name__,
                                      "http_status": getattr(error, "status", None),
                                      "request_id": getattr(error, "request_id", None),
                                      "error": str(getattr(error, "message", None) or error)[:400]})

    def _lookup_audit(self, comp: str, start: datetime, end: datetime, max_pages: int) -> EventIndex | None:
        if self.deadline and time.time() > self.deadline:
            self.stats["audit_skipped_time"] += 1
            return None
        try:
            events, truncated = self.svc.audit.fetch(self.region, comp, start, end, self.deadline, max_pages)
            if truncated:
                self.stats["audit_truncated"] += 1
            return EventIndex(events)
        except Exception as e:  # noqa: BLE001 - attribution is best effort
            code = getattr(e, "code", None) or type(e).__name__
            log.warning("audit lookup failed for %s in %s: %s", comp, self.region, code)
            self._audit_issue(comp, "list_events", e)
            return None

    def _attribution_matches(self, index, comp: str, rid: str, since: datetime, op: str,
                             allow_broad: bool = False) -> list[dict]:
        start = since - self.margin
        matches = index.match(rid, start, op, allow_broad) if index else []
        if self.rtype != "compute_instance" or op != "CREATED":
            return matches

        def launches(events):
            # A later instance update can name a different caller. Use the launch of this exact OCID.
            return [e for e in events if e.get("resource_id") == rid
                    and (e.get("event_name") or "").lower() == "launchinstance"
                    and e.get("action") == "POST" and _succeeded(e.get("status"))
                    and any((e.get("actor") or {}).get(k) for k in ("principal_name", "principal_id"))]

        matches = launches(matches)
        if matches or self.preset_index is not None or not self.t.use_audit or self.svc.audit is None:
            return matches
        key = (comp, since)
        if key not in self.launch_indexes:
            now = datetime.now(timezone.utc)
            if not now - MAX_AUDIT_LOOKBACK <= since <= now:
                return []
            # Busy compartments can exhaust the broad lookup before it reaches the launch.
            start = max(start, since - timedelta(minutes=1))
            end = min(now, since + timedelta(minutes=1))
            if start >= end:
                return []
            self.launch_indexes[key] = self._lookup_audit(comp, start, end, self.t.audit_max_pages)
        narrow = self.launch_indexes[key]
        return launches(narrow.match(rid, since - self.margin, op)) if narrow else []

    def _attribute(self, comp: str, entries: list[tuple[dict, datetime]], pending: list[dict],
                   addenda: list[dict]) -> list[dict]:
        """Attach audit data to new records; resolve earlier pending ones. Returns pending to keep."""
        keep: list[dict] = []
        horizon = self.detected - timedelta(hours=self.t.attribution_retry_hours)
        pending = [p for p in pending if (parse_ts(p["detected_at"]) or self.detected) >= horizon or
                   (not p.get("retried") and self.t.attribution_retry_hours > 0 and
                    (parse_ts(p["detected_at"]) or self.detected) >= horizon - timedelta(days=1))]
        index = self.preset_index
        if index is None and self.t.use_audit and self.svc.audit is not None and (entries or pending):
            starts = [s for _, s in entries] + [parse_ts(p["since"]) or self.detected for p in pending]
            start = max(min(starts) - self.margin, datetime.now(timezone.utc) - MAX_AUDIT_LOOKBACK)
            index = self._lookup_audit(comp, start, datetime.now(timezone.utc), self.t.audit_max_pages)
            from .deletion_audit import NAMES, evidence
            if self.rtype in NAMES and any(r["operation"] == "DELETED" for r,_ in entries) and (not self.deadline or self.deadline-time.time()>30):
                try:
                    deleted = evidence(self.svc.ctx, self.region, comp, self.rtype, max(start,self.detected-timedelta(days=7)), self.detected,
                                       (row for row, _ in entries if row["operation"] == "DELETED"))
                    index = index or EventIndex([])
                    for rid, events in deleted.by_resource.items():
                        index.by_resource[rid].extend(events)
                except Exception as exc:
                    self._audit_issue(comp, "search_logs", exc)
                    log.warning("Deletion Audit lookup unavailable: %s", type(exc).__name__)
        for rec, since in entries:
            rid = rec["resource"]["id"]
            membership = self.rtype in ("iam_group", "iam_user") and any(
                diff.get("path", "").removesuffix("[]") in ("member_names", "group_names") for diff in rec["diff"])
            matches = self._attribution_matches(index, comp, rid, since, rec["operation"], membership)
            if not matches and self.preset_index is None and self.t.use_audit and getattr(self.svc, "ctx", None) and (not self.deadline or self.deadline - time.time() > 25):
                from .config_audit import lookup
                try:
                    audit = lookup(self.svc.ctx, rec, since - self.margin, self.detected)
                    if audit:
                        rec.update(audit)
                        continue
                except Exception as exc:
                    self._audit_issue(comp, "search_logs", exc)
            if matches:
                self._apply(rec, matches)
                if rec["operation"] == "DELETED" and self.preset_index is None and getattr(self.svc, "v3", None):
                    from .deletion_audit import publish_activity
                    try:
                        publish_activity(self.svc, self.tree, rec["resource"], matches[-1], rec["actor"])
                    except Exception as exc:
                        self._audit_issue(comp, "publish_deletion_activity", exc)
            elif self.t.use_audit and self.t.attribution_retry_hours > 0:
                keep.append({"change_id": rec["change_id"], "seq": rec["seq"], "rid": rid,
                             "op": rec["operation"], "since": iso(since), "detected_at": self.detected_iso,
                             "name": rec["resource"].get("name"),
                             "compartment_id": rec["resource"].get("compartment_id"), "membership": membership})
        for p in pending:
            matches = self._attribution_matches(index, comp, p["rid"], parse_ts(p["since"]) or self.detected,
                                                p["op"], p.get("membership", False))
            detected = parse_ts(p["detected_at"]) or self.detected
            matches = [e for e in matches if (parse_ts(e.get("event_time")) or self.detected) <= detected]
            audit = None
            if not matches and self.preset_index is None and self.t.use_audit and getattr(self.svc, "ctx", None):
                if self.deadline and self.deadline - time.time() <= 25:
                    keep.append(p)
                    continue
                try:
                    from .config_audit import lookup
                    path = self._record_key(p["rid"], p["seq"], p["change_id"])
                    original = self.svc.history_store.get_json(path)
                    if original:
                        since = parse_ts(p["since"]) or detected
                        audit = lookup(self.svc.ctx, original, since - self.margin, detected)
                except Exception as exc:
                    self._audit_issue(comp, "retry_audit_attribution", exc)
            if not matches and not audit:
                keep.append({**p, "retried": True})
                continue
            chosen = matches[0] if matches and p["op"] == "CREATED" else matches[-1] if matches else {}
            attributed = audit or {"changed_at": chosen["event_time"], "time_source": "audit", "actor": chosen["actor"],
                                   "audit_events": [_compact(e) for e in matches[-MAX_AUDIT_EVENTS_PER_RECORD:]]}
            addenda.append({
                "schema_version": SCHEMA_VERSION, "kind": "attribution", "change_id": p["change_id"],
                "seq": p["seq"], "resource": {"id": p["rid"], "name": p.get("name"),
                                              "resource_type": self.rtype, "region": self.region,
                                              "compartment_id": comp},
                **attributed, "change_detected_at": p["detected_at"],
                "attributed_at": self.detected_iso, "run_id": self.run_id,
                "_key": self._record_key(p["rid"], p["seq"], p["change_id"], "__attribution")})
        return keep

    @staticmethod
    def _apply(rec: dict, events: list[dict]) -> None:
        chosen = events[0] if rec["operation"] == "CREATED" else events[-1]
        rec["changed_at"] = chosen["event_time"]
        rec["time_source"] = "audit"
        rec["actor"] = chosen["actor"]
        rec["audit_events"] = [_compact(e) for e in events[-MAX_AUDIT_EVENTS_PER_RECORD:]]

    # ---- watches and alerts ----
    def _watch_matches(self, rec: dict) -> list[dict]:
        out: list[dict] = []
        comp = rec["resource"]["compartment_id"]
        for w in self.t.watches:
            if not w.enabled or w.audit_events or self.rtype not in w.resource_types:
                continue
            scope = self.rs.watch_scope(w, self.tree)
            if scope is not None and comp not in scope:
                continue
            hits = watch_hits(w, rec)
            if hits:
                out.append({"watch_id": w.id, "name": w.name, "severity": w.severity,
                            "topic": w.notify_topic, "matches": hits[:20]})
        if not out and self.t.alert_all_changes:
            out.append({"watch_id": "ALL", "name": "Configuration change", "severity": self.t.default_severity,
                        "topic": self.t.notify_topic, "matches": rec["diff"][:20]})
        return out

    def _alert(self, records: list[dict]) -> None:
        per_topic: dict[str, list[tuple[dict, dict]]] = defaultdict(list)
        floor = SEV_RANK[self.rs.min_severity]
        fired: dict[str, tuple[dict, dict, bool]] = {}      # the last match of each alert, for the status record
        for rec in records:
            for m in rec["watch_matches"]:
                if m["watch_id"] != "ALL":
                    fired[m["watch_id"]] = (rec, m, False)
                if SEV_RANK[m["severity"]] < floor:
                    continue
                topic = self.rs.topic_by_name(m["topic"], self.svc.default_topic_id)
                if topic is None:
                    log.error("watch %s: notification topic %r is not configured", m["watch_id"], m["topic"])
                    continue
                per_topic[topic].append((rec, m))
                if m["watch_id"] in fired:
                    fired[m["watch_id"]] = (rec, m, True)
        for topic, items in per_topic.items():
            title, body = format_change_notification(
                self.region, self.rtype, self.run_id, items, self.rs.max_per_notification,
                self.svc.history_store.uri)
            self.svc.notifier.publish(topic, title, body)      # raises on failure so the run is retried
            self.stats["alerts_sent"] += 1
        src = "event" if "-evt-" in self.run_id else "scan"
        for wid, (rec, m, emailed) in fired.items():
            res = rec["resource"]
            status.mark_alert(self.svc, wid, m["severity"], src, res.get("name") or res.get("id") or "", emailed,
                              f"{rec['operation'].lower()} on {self.rtype}")

    # ---- WORM writes ----
    def _write(self, records: list[dict], baselines: dict[str, list[dict]], addenda: list[dict]) -> None:
        hist = self.svc.history_store
        for rec in records + addenda:
            key = rec["_key"]
            body = json.dumps({k: value for k, value in rec.items() if k != "_key"}, default=str, separators=(",", ":"))
            if not hist.put_new(key, body):
                self.stats["already_recorded"] += 1
            if getattr(self.svc, "archive", None):
                self.svc.archive.record("changes", rec.get("detected_at") or rec["changed_at"],
                                        {k: v for k, v in rec.items() if k != "_key"})
        v3 = getattr(self.svc, "v3", None)
        if v3 is not None:              # dual write; a failure is reported in the stats, never raised
            from .v3_sink import guarded
            report: dict = {}
            guarded(report, "changes", v3.changes, self.tree, records, getattr(self.svc, "archive", None))
            guarded(report, "attributions", v3.attributions, addenda)
            for name, value in report["v3"].items():
                self.stats[f"v3_{name}"] = value
        for comp, recs in baselines.items():
            lines = []
            for rec in recs:
                lines.append(json.dumps({k: value for k, value in rec.items() if k != "_key"},
                                        default=str, separators=(",", ":")))
            key = f"baseline/type={self.rtype}/region={self.region}/comp={comp}/{self.run_id}.jsonl"
            if not hist.put_new(key, "\n".join(lines) + "\n", "application/x-ndjson"):
                self.stats["already_recorded"] += 1
