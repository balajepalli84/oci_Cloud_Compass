"""Activity: one row per OCI Audit (or Events) record, stored under the resource it is about."""
from __future__ import annotations

from . import keys
from .client import Put
from .resources import stub_row
from .timeline import Timeline, plans

PLANS = plans("ev", "eid", {"compartment": ("cmp", "cmp_key"), "service": ("svc", "service"),
                            "actor": ("actor", "actor_key")})


def subject(record: dict) -> str:
    """The resource an event is about, or a per-compartment placeholder for events with no OCID."""
    resource = record.get("resource") or {}
    return resource.get("id") or f"audit:{resource.get('compartment_id') or 'tenancy'}"


def event_row(tid: str, record: dict, *, service: str, ancestors=()) -> dict:
    """`record` is guard.events.activity_record output."""
    resource, actor = record.get("resource") or {}, record.get("actor") or {}
    at = keys.to_ms(record["event_time"])
    actor_ref = actor.get("principal_id") or str(actor.get("principal_name") or "").lower()
    region = record.get("region")
    return {
        "tid": tid, "rkey": keys.rkey(subject(record)), "rtime": keys.reverse(at),
        "eid": keys.digest(str(record["event_id"]), 16), "event_time": at,
        "service": service, "operation": record.get("operation"), "category": record.get("category"),
        "actor_key": keys.short(actor_ref), "actor": actor, "cmp_key": keys.short(resource.get("compartment_id")),
        "region": region, "request_id": record.get("request_id"), "record": record,
        "facets": keys.facets(keys.compartment_facets(ancestors),
                              [keys.facet("s", service), keys.facet("cat", record.get("category")),
                               keys.facet("op", record.get("operation")), region and keys.facet("r", region),
                               actor_ref and keys.facet("a", keys.short(actor_ref))]),
    }


class Activity(Timeline):
    def __init__(self, db):
        super().__init__(db, "event", PLANS)
        self.resources_table = db.table("resource")

    def add(self, tid: str, record: dict, *, service: str, ancestors=()) -> bool:
        """Insert once: False when this event was already recorded (a retried batch)."""
        row = event_row(keys.tenant(tid), record, service=service, ancestors=ancestors)
        parent = stub_row(tid, subject(record), row["event_time"], (record.get("resource") or {}).get("compartment_id"))
        added = self.db.write([Put(self.resources_table, parent, if_absent=True, required=False),
                               Put(self.table, row, if_absent=True)])
        if added or not row["actor_key"]:
            return added
        key = {k: row[k] for k in ("tid", "rkey", "rtime", "eid")}
        for _ in range(3):
            existing, version = self.db.get(self.table, key)
            if not existing or existing.get("actor_key"):
                return False
            existing["actor"] = existing["record"]["actor"] = row["actor"]
            existing["actor_key"] = row["actor_key"]
            existing["facets"] = keys.facets(existing.get("facets") or [], [keys.facet("a", row["actor_key"])])
            if self.db.write([Put(self.table, existing, match_version=version)]):
                return False
        raise RuntimeError("Could not update the Audit actor after concurrent changes")
