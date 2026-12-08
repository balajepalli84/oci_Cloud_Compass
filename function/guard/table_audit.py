"""WORM archive for Config Guard’s NoSQL writes and OCI table administration."""
from __future__ import annotations

import hashlib
import json
import uuid
from concurrent.futures import ThreadPoolExecutor
from copy import copy
from datetime import datetime, timedelta, timezone

import oci

PREFIX = "table-audit/"
MUTATIONS = {"createtable", "altertable", "droptable", "deletetable", "movetable", "changetablecompartment",
             "createindex", "dropindex", "deleteindex", "addreplica", "dropreplica", "deletereplica",
             "insert", "upsert", "update", "updaterow", "deleterow", "delete", "put", "putrow"}


def actor_prefix(actor):
    return f"{PREFIX}{hashlib.sha256(actor.strip().casefold().encode()).hexdigest()[:24]}/" if actor else PREFIX


def _save(store, record, when):
    key = f"{actor_prefix(record['by'])}{when:%Y/%m/%d}/{when:%Y%m%dT%H%M%S%f}-{record['id']}.json"
    store.put_new(key, json.dumps(record, default=str, separators=(",", ":")))


class Journal:
    def __init__(self, store, actor, role):
        self.store, self.actor, self.role = store, actor, role
        self.changes = []

    def saved(self, table, region, row, option):
        digest = hashlib.sha256(json.dumps(row, sort_keys=True, default=str, separators=(",", ":")).encode()).hexdigest()
        self.changes.append({"op": {"IF_ABSENT": "Inserted", "IF_PRESENT": "Updated"}.get(option, "Upserted"),
                             "kind": "row", "id": row.get("docid") or row["record_key"], "table": table, "region": region,
                             "segment": row.get("segment"), "sha256": digest})

    def service(self, service):
        # Keep capabilities attached at runtime, including custom-check storage and policy management.
        audited = copy(service)
        for name in ("store", "history_store", "config_store", "audit_store"):
            store = getattr(service, name)
            if hasattr(store, "with_write_audit"):
                setattr(audited, name, store.with_write_audit(self.saved))
        return audited

    def flush(self):
        if self.changes:
            now = datetime.now(timezone.utc)
            _save(self.store, {"id": uuid.uuid4().hex, "at": now.isoformat(), "by": self.actor,
                               "action": "NoSQL row writes", "source": self.role, "changes": self.changes}, now)


def archive_oci_changes(ctx, store, compartment, regions, start=None, end=None):
    end = end or datetime.now(timezone.utc)
    start = start or end - timedelta(hours=6)

    def archive(region):
        count = 0
        client = ctx.client(oci.audit.AuditClient, region)
        window = start
        while window < end:
            through = min(window + timedelta(hours=24), end)
            for response in oci.pagination.list_call_get_all_results_generator(client.list_events, "response", compartment, window, through):
                for event in response.data:
                    event_type = (event.event_type or "").lower()
                    if not event_type.startswith("com.oraclecloud.nosql.") or event_type.endswith(".begin"):
                        continue
                    data = event.data
                    operation = (data.event_name or "").lower()
                    if operation not in MUTATIONS:
                        continue
                    at = event.event_time
                    ident = data.identity
                    actor = (ident.principal_name or ident.principal_id) if ident else None
                    request_id = data.request.id if data.request else None
                    rec_id = hashlib.sha256(f"{region}|{event.event_id}|{operation}|{request_id}".encode()).hexdigest()[:32]
                    target = data.resource_name or data.resource_id or "NoSQL table"
                    state = data.state_change
                    change = {"op": data.event_name, "kind": "table", "id": target, "table": target, "region": region}
                    if state and operation in {"createtable", "altertable", "createindex", "dropindex", "addreplica", "dropreplica"}:
                        change.update(before=state.previous, after=state.current)
                    _save(store, {"id": rec_id, "at": at.isoformat(), "by": actor or "Unknown OCI principal",
                                  "action": f"NoSQL · {data.event_name}", "source": "OCI Audit", "region": region,
                                  "source_ip": ident.ip_address if ident else None, "request_id": request_id,
                                  "status": data.response.status if data.response else None, "changes": [change]}, at)
                    count += 1
            window = through
        return count

    with ThreadPoolExecutor(max_workers=6) as pool:
        return sum(pool.map(archive, regions))
