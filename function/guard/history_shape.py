"""The shape of a configuration change record as the viewer returns it (shared by viewer.py and v3_sink.py)."""
from __future__ import annotations

import json

from .changes import parse_ts

MAX_VALUE_CHARS = 4000         # long attribute values in diffs are cut for transport


def trim(v):
    s = json.dumps(v, default=str)
    return v if len(s) <= MAX_VALUE_CHARS else s[:MAX_VALUE_CHARS] + "…"


def compact_change(rec: dict, include_policy_statements: bool = False) -> dict:
    if rec.get("kind") == "change":
        out = {k: v for k, v in rec.items() if k not in ("config", "last_config", "policy_statements")}
        out["diff"] = [{**d, **{k: trim(d[k]) for k in ("before", "after") if k in d}} for d in rec.get("diff") or []][:200]
        if rec.get("operation") == "CREATED":
            created = parse_ts((rec.get("config") or {}).get("time_created"))
            if created:
                out["resource_created_at"] = created.isoformat()
        if include_policy_statements and (rec.get("resource") or {}).get("resource_type") == "iam_policy":
            snapshot_key = {"CREATED": "config", "DELETED": "last_config"}.get(rec.get("operation"))
            statements = (rec.get(snapshot_key) or {}).get("statements")
            if isinstance(statements, list):
                out["policy_statements"] = [statement for statement in statements if isinstance(statement, str)]
        return out
    return rec
