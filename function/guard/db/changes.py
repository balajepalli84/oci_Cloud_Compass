"""Configuration changes: written with the resource's new configuration in one atomic batch."""
from __future__ import annotations

from . import keys
from .client import Put
from .timeline import Timeline, plans

PLANS = plans("chg", "cid", {"compartment": ("cmp", "cmp_key"), "type": ("type", "rtype")})


def change_row(resource: dict, *, op: str, paths, diff, run_id: str | None, changed_ms: int,
               detected_ms: int | None = None, change_id: str | None = None, seq: int | None = None,
               actor: dict | None = None, time_source: str = "scan") -> dict:
    """`resource` is the new resource row (or the last known row for a deletion). The key uses the detection
    time, which never changes, so a later Audit attribution can update the same row."""
    detected_ms = changed_ms if detected_ms is None else detected_ms
    cid = change_id or keys.digest(f"{resource['rkey']}|{detected_ms}|{op}|{resource.get('config_hash')}", 12)
    return {
        "tid": resource["tid"], "rkey": resource["rkey"], "rtime": keys.reverse(detected_ms), "cid": cid,
        "changed_at": changed_ms, "detected_at": detected_ms, "seq": seq, "op": op, "paths": sorted(paths),
        "diff": diff, "diff_ref": None, "run_id": run_id, "actor": actor, "time_source": time_source,
        "rtype": resource.get("rtype"), "service": resource.get("service"), "cmp_key": resource.get("cmp_key"),
        "facets": keys.facets(resource.get("facets") or [], [keys.facet("op", op), _actor_facet(actor)]),
    }


def _actor_facet(actor: dict | None) -> str | None:
    ref = (actor or {}).get("principal_id") or str((actor or {}).get("principal_name") or "").lower()
    return keys.facet("a", keys.short(ref)) if ref else None


class Changes(Timeline):
    def __init__(self, db):
        super().__init__(db, "change", PLANS)
        self.resources_table = db.table("resource")

    def record(self, resource: dict, change: dict) -> bool:
        """The new resource row and its change together. A repeated change is ignored."""
        if (resource["tid"], resource["rkey"]) != (change["tid"], change["rkey"]):
            raise ValueError("A change must be written with its own resource.")
        return self.db.write([Put(self.resources_table, resource), Put(self.table, change, if_absent=True, required=False)])

    def attribute(self, tid: str, resource_id: str, *, detected_ms: int, change_id: str, actor: dict | None,
                  changed_ms: int, record_fields: dict | None = None) -> bool:
        """Record who made an earlier change, once the Audit log has it. False when the change is unknown.
        record_fields: what to set on the viewer's copy (default: actor, changed_at and time_source)."""
        key = {"tid": keys.tenant(tid), "rkey": keys.rkey(resource_id), "rtime": keys.reverse(detected_ms),
               "cid": change_id}
        row, version = self.db.get(self.table, key)
        if row is None:
            return False
        row.update(actor=actor, changed_at=changed_ms, time_source=(record_fields or {}).get("time_source", "audit"),
                   facets=keys.facets(row.get("facets") or [], [_actor_facet(actor)]))
        if isinstance(row.get("record"), dict):            # the viewer's copy of the change
            row["record"].update(record_fields or {"actor": actor, "changed_at": keys.from_ms(changed_ms),
                                                   "time_source": "audit"})
        return self.db.write([Put(self.table, row, match_version=version)])
