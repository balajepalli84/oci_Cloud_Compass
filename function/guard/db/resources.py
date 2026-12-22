"""Resources: one parent row per tenant resource. Findings, changes and events are stored under it."""
from __future__ import annotations

import json

from . import keys
from .client import Put
from .paging import Plan, page

PLANS = {
    "type": Plan("res_type", ("rtype",), ("last_seen", "rkey"), descending=True),
    "compartment": Plan("res_cmp", ("cmp_key",), ("rtype", "rkey")),
    "service": Plan("res_svc", ("service",), ("rtype", "rkey")),
    "facet": Plan("res_facet", ("facets[]",), ("rkey",)),
}


def resource_row(tid: str, resource: dict, *, rtype: str, service: str, now_ms: int,
                 ancestors=(), previous: dict | None = None) -> dict:
    """The parent row for a collected resource. `ancestors` are compartment OCIDs from the resource's
    compartment up to the root; they make subtree searches a single facet lookup."""
    ocid, region = resource["id"], resource.get("region")
    config = json.dumps(resource, sort_keys=True, default=str, separators=(",", ":"))
    return {
        "tid": tid, "rkey": keys.rkey(ocid), "ocid": ocid, "rtype": rtype, "service": service,
        "region": region, "name": resource.get("name"),
        "cmp_key": keys.short(resource.get("compartment_id")), "compartment_id": resource.get("compartment_id"),
        "compartment_path": resource.get("compartment_path"), "lifecycle": resource.get("lifecycle_state"),
        "first_seen": (previous or {}).get("first_seen") or now_ms, "last_seen": now_ms, "deleted_at": None,
        "config_hash": keys.digest(config, 32), "config": json.loads(config), "config_ref": None,
        "facets": keys.facets(keys.compartment_facets(ancestors),
                              [keys.facet("s", service), keys.facet("t", rtype), region and keys.facet("r", region)]),
    }


def stub_row(tid: str, resource_id: str, now_ms: int, compartment_id: str | None = None) -> dict:
    """A minimal parent for events about a resource no scan has collected yet. Written only if absent."""
    return {"tid": tid, "rkey": keys.rkey(resource_id), "ocid": resource_id, "first_seen": now_ms,
            "last_seen": now_ms, "cmp_key": keys.short(compartment_id), "compartment_id": compartment_id,
            "facets": []}


class Resources:
    def __init__(self, db):
        self.db = db
        self.table = db.table("resource")

    def get(self, tid: str, resource_id: str) -> dict | None:
        row, _ = self.db.get(self.table, {"tid": keys.tenant(tid), "rkey": keys.rkey(resource_id)})
        return row if row and row["ocid"] == resource_id else None

    def put(self, row: dict) -> bool:
        return self.db.write([Put(self.table, row)])

    def children(self, tid: str, resource_id: str, child: str, limit: int = 50) -> list[dict]:
        """Rows of one child table for one resource, read from a single shard in key order.
        Event and change keys hold reversed time, so they come back newest first."""
        if child not in ("finding", "change", "event"):
            raise ValueError("Unknown child table.")
        binds = {"tid": keys.tenant(tid), "rkey": keys.rkey(resource_id)}
        return self.db.query(f"SELECT * FROM {self.db.table('resource.' + child)} t "
                             f"WHERE t.tid = $tid AND t.rkey = $rkey LIMIT {max(1, min(int(limit), 500))}", binds)

    def list(self, tid: str, by: str, value: str, *, cursor=None, limit=50, region=None):
        plan = PLANS[by]
        name = "facet" if plan.multikey else plan.equal[0]
        filters = [("t.region = $region", {"region": region})] if region else []
        return page(self.db, self.table, plan, keys.tenant(tid), {name: value},
                    filters=filters, cursor=cursor, limit=limit)
