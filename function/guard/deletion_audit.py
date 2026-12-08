"""Resolve scan-detected disappearances against successful resource deletion events."""
from datetime import datetime, timedelta, timezone
import json
import re
from urllib.parse import unquote, urlsplit

import oci

from .activity import identity_values
from .changes import EventIndex, _compact, iso, parse_ts


NAMES = {"iam_group": ("DeleteGroup",), "iam_policy": ("DeletePolicy",),
         "iam_user": ("DeleteUser",), "vault_secret": ("DeleteSecret",),
         "compute_instance": ("TerminateInstance",), "boot_volume": ("DeleteBootVolume",),
         "object_storage_bucket": ("DeleteBucket",)}


def bucket_target(event, compartment, buckets):
    if event.get("compartment_id") != compartment:
        return None
    for field in ("path", "resource_id"):
        path = urlsplit(event.get(field) or "").path
        match = re.fullmatch(r"/n/([^/]+)/b/([^/]+)/?", path)
        if match:
            candidates = buckets.get(tuple(unquote(value) for value in match.groups()), [])
            if len(candidates) == 1:
                bucket = candidates[0]
                created = parse_ts(bucket.get("time_created"))
                deleted = parse_ts(event.get("event_time"))
                if created and deleted and created <= deleted:
                    return bucket["id"]
    return None


def evidence(ctx, region, compartment, kind, start, end, rows=()):
    from .events import parse_entry
    buckets = {}
    if kind == "object_storage_bucket":
        for row in rows:
            cfg = row.get("last_config") or {}
            if cfg.get("namespace") and cfg.get("id") == row["resource"]["id"]:
                buckets.setdefault((cfg["namespace"], cfg.get("name")), []).append(cfg)
    predicates = [f"data.eventName = '{name}'" for name in NAMES[kind]]
    scim = {"iam_group":"group", "iam_user":"user"}.get(kind)
    event_id = f"admin.{scim}.delete.success" if scim else None
    if event_id:
        predicates.append(f"data.additionalDetails.eventId = '{event_id}'")
    query = f'search "{compartment}/_Audit" | where ' + " or ".join(predicates)
    client = ctx.client(oci.loggingsearch.LogSearchClient, region, timeout=(3, 25),
                        retry_strategy=oci.retry.NoneRetryStrategy())
    req = oci.loggingsearch.models.SearchLogsDetails(time_start=start, time_end=end,
                                                      search_query=query, is_return_field_info=False)
    page = None
    events = []
    while True:
        result = client.search_logs(req, limit=1000, **({"page":page} if page else {}))
        for item in result.data.results:
            raw = item.data.get("logContent") or {}
            ev = parse_entry(raw)
            if not ev:
                continue
            info, before, _ = identity_values(ev["details"])
            domain_success = event_id and info.get("eventId") == event_id
            if not domain_success and ev["event_name"] not in NAMES[kind]:
                continue
            if not (domain_success and ev["status"] is None or re.fullmatch(r"2\d\d", str(ev["status"]))):
                continue
            actor = ev["actor"]
            actor["principal_name"] = actor.get("principal_name") or info.get("actorName")
            actor["principal_id"] = actor.get("principal_id") or info.get("actorId")
            if not (actor["principal_name"] or actor["principal_id"]):
                continue
            targets = [ev["resource_id"], (before or {}).get("ocid"), info.get("adminResourceId")]
            if buckets:
                targets.append(bucket_target(ev, compartment, buckets))
            targets.extend(str(ev.get("path") or "").split("?")[0].split("/"))
            for rid in {r for r in targets if isinstance(r,str) and r.startswith("ocid1.")}:
                events.append({**ev, "resource_id":rid, "action":"DELETE", "details":{}})
        page = result.next_page
        if not page:
            return EventIndex(events)


def publish_activity(svc, tree, resource, event, actor):
    """Publish the confirmed Audit event under its original ID so both views can link it."""
    from .events import activity_record
    kind = resource.get("resource_type")
    if kind not in NAMES or not event.get("event_id") or not actor:
        return
    if event.get("action") != "DELETE":
        return
    category = {"iam_group":"Users & groups", "iam_user":"Users & groups", "iam_policy":"IAM policies",
                "object_storage_bucket":"Object Storage", "compute_instance":"Compute",
                "boot_volume":"Block Storage", "vault_secret":"Security"}[kind]
    ev = {**event, "source":"audit-log", "resource_id":resource["id"], "resource_name":resource.get("name"),
          "compartment_id":resource.get("compartment_id"), "region":resource.get("region"), "actor":actor}
    path, record = activity_record(ev, category, NAMES[kind][0].lower())
    if resource.get("compartment_path"):
        record["compartment_path"] = resource["compartment_path"]
    svc.v3.activity(tree, record)
    svc.history_store.put_new(path, json.dumps(record))


def repair(svc, payload):
    """Operator-invoked backfill. Read original records and accept attribution only from OCI."""
    config = payload.get("operation") == "backfill-config-audit"
    paths = payload.get("change_keys")
    if not isinstance(paths, list) or not 1 <= len(paths) <= 200:
        raise ValueError("Supply 1 to 200 deletion record keys")
    rows = []
    for path in paths:
        if not re.fullmatch(r"changes/type=[a-z_]+/res=[0-9a-f]{16}/\d{10}__[0-9a-f]{24}\.json", path):
            raise ValueError("Invalid change record key")
        row = svc.history_store.get_json(path)
        if row and (config or row.get("operation") == "DELETED") and not row.get("actor"):
            rows.append((path,row))
    if not rows:
        return {"matched":0,"eligible":0}
    scopes = {(r["resource"]["region"],r["resource"]["compartment_id"],r["resource"]["resource_type"],r["detected_at"]) for _,r in rows}
    if len(scopes) != 1:
        raise ValueError("Choose one scan time, region, compartment and resource type")
    region, comp, kind, detected = scopes.pop()
    end = parse_ts(detected)
    start = end - timedelta(days=7)
    index = None if config else evidence(svc.ctx, region, comp, kind, start, end, (row for _, row in rows))
    count = 0
    for path,r in rows:
        if config:
            from .config_audit import lookup
            audit = lookup(svc.ctx, r, end - timedelta(days=1), end)
            if not audit:
                continue
        matches = [] if config else index.match(r["resource"]["id"], start, "DELETED")
        if not config and not matches:
            continue
        chosen = matches[-1] if matches else {}
        a = {"schema_version":1,"kind":"attribution","change_id":r["change_id"],"seq":r["seq"],
             "resource":r["resource"],"changed_at":chosen.get("event_time"),"time_source":"audit",
             "actor":chosen.get("actor"),"change_detected_at":detected,"audit_events":[_compact(chosen)],
             "attributed_at":iso(datetime.now(timezone.utc)),"run_id":r["run_id"]}
        if config:
            a.update(audit)
        key = path[:-5]+"__attribution.json"
        if not svc.history_store.put_new(key,json.dumps(a)):
            a = svc.history_store.get_json(key)
        if svc.archive:
            svc.archive.record("changes", a["changed_at"], a)
        count += svc.v3.attributions([a])
    return {"matched":count,"eligible":len(rows)}
