"""Explain the Audit timestamp on a privileged profile using its own recorded dependencies."""
import json
import re
from datetime import timedelta, timezone

import oci

from .changes import parse_ts
from .db.keys import digest
from .privileged_access import UPDATES, latest

METADATA = {"meta", "idcsLastModifiedBy", "timeModified", "lastModified", "etag"}
VALUE_FIELDS = {"riskLevel", "active", "bypassNotification"}


def field_changes(before, after):
    rows = []
    def walk(a, b, path):
        if isinstance(a, dict) and isinstance(b, dict):
            for key in sorted(a.keys() | b.keys()):
                if key not in METADATA:
                    walk(a.get(key), b.get(key), [*path, key])
        elif a != b and path:
            key = path[-1]
            row = {"field": ".".join(path)}
            if key in VALUE_FIELDS and all(v is None or isinstance(v, bool) or
                    (isinstance(v, str) and re.fullmatch(r"[a-zA-Z0-9 _-]{1,32}", v)) for v in (a,b)):
                row.update(before=a, after=b)
            rows.append(row)
    walk(before, after, [])
    return rows


def explain(svc, profile):
    rid = profile["id"]
    updates = svc.store.get_json(UPDATES + digest(rid, 1) + ".json") or {}
    at = (updates.get(rid) or {}).get("at")
    last = latest(profile.get("updated"), profile.get("last_checked"), at,
                  (profile.get("secret_rotation") or {}).get("rotated_at"))
    if not at or parse_ts(at) != parse_ts(last):
        source = "Inventory scan" if last and last == profile.get("last_checked") else "Profile metadata"
        return {"source": source, "at": last, "events": []}
    stamp = parse_ts(at)
    targets = {rid, *profile.get("aliases", [])}
    for grant in profile.get("grants", []):
        targets.update(grant.get(k) for k in ("policy_id", "group_ocid", "role_id"))
    targets.discard(None)
    targets.discard("")
    client = svc.ctx.client(oci.audit.AuditClient, region=profile.get("region") or svc.ctx.home_region,
                            timeout=(3,8), retry_strategy=oci.retry.NoneRetryStrategy())
    events = {}
    for compartment in dict.fromkeys([svc.ctx.tenancy_id, profile.get("compartment")]):
        if not compartment or not compartment.startswith(("ocid1.compartment.", "ocid1.tenancy.")):
            continue
        for event in oci.pagination.list_call_get_all_results_generator(
                client.list_events, "record", compartment, stamp-timedelta(seconds=1), stamp+timedelta(seconds=1)):
            data = event.data
            if not data or event.event_time.replace(microsecond=0) != stamp.replace(microsecond=0):
                continue
            details = data.additional_details or {}
            ids = {data.resource_id, *(details.get(k) for k in ("adminResourceOcid","adminResourceId","targetId","userId","groupId","appId") if isinstance(details.get(k), str))}
            if not ids.intersection(targets):
                continue
            def mapping(key):
                value = details.get(key)
                if isinstance(value, str):
                    try: value = json.loads(value)
                    except ValueError: return None
                return value if isinstance(value, dict) else None
            before, after = mapping("adminValuesRemoved"), mapping("adminValuesAdded")
            state = data.state_change
            changes = field_changes(before, after) if before is not None and after is not None else []
            if state and isinstance(state.previous,dict) and isinstance(state.current,dict):
                known = {c["field"] for c in changes}
                changes.extend(c for c in field_changes(state.previous,state.current) if c["field"] not in known)
            events[event.event_id] = {"operation": data.event_name, "at":event.event_time.astimezone(timezone.utc).isoformat(),
                "target":data.resource_id, "name":data.resource_name,
                "actor":details.get("actorName") or getattr(data.identity,"principal_name",None),
                "changes":changes}
    return {"source":"OCI Audit", "at":at, "events":sorted(events.values(),key=lambda e:e["at"],reverse=True)}
