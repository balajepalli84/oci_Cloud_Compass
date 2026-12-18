"""Merge change records with their delayed audit attributions."""
from __future__ import annotations

from .history_shape import compact_change as _compact_change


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
