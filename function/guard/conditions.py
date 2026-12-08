"""Evaluation of the declarative condition language.

A condition is one of:
  {"all": [cond, ...]}   {"any": [cond, ...]}   {"not": cond}
  {"attr": "<dotted.path>", "op": "<operator>", "value": <json>, "where": cond, "ignore_case": bool}

Attribute paths walk nested dicts ("freeform_tags.Owner", "defined_tags.Ops.CostCenter").
The path "." refers to the value itself, which is useful inside any_match/all_match
over lists of scalars (for example IAM policy statements).
"""
from __future__ import annotations

import regex
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any

OPS_NO_VALUE = {"exists", "not_exists"}
OPS_NESTED = {"any_match", "all_match", "none_match"}
OPS_WITH_VALUE = {
    "eq", "ne", "in", "not_in", "contains", "not_contains", "starts_with", "ends_with",
    "matches", "not_matches", "gt", "gte", "lt", "lte", "older_than_days",
    "newer_than_days", "intersects",
}
ALL_OPS = OPS_NO_VALUE | OPS_NESTED | OPS_WITH_VALUE


def get_path(obj: Any, path: str) -> Any:
    if path == ".":
        return obj
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def is_present(v: Any) -> bool:
    return v is not None and v != "" and v != [] and v != {}


def referenced_fields(cond: dict) -> set[str]:
    if "all" in cond or "any" in cond:
        return set().union(*(referenced_fields(child) for child in (cond.get("all") or cond.get("any") or [])))
    if "not" in cond:
        return referenced_fields(cond["not"])
    return {cond["attr"].split(".", 1)[0]} if "attr" in cond else set()


@lru_cache(maxsize=512)
def _regex(pattern: str, ignore_case: bool):
    return regex.compile(pattern, regex.IGNORECASE if ignore_case else 0)


def _norm(v: Any, ic: bool) -> Any:
    return v.lower() if ic and isinstance(v, str) else v


def _num(v: Any):
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str):
        try:
            return float(v)
        except ValueError:
            return None
    return None


def _parse_dt(v: Any):
    if isinstance(v, datetime):
        dt = v
    elif isinstance(v, str):
        try:
            dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _contains(actual: Any, value: Any, ic: bool) -> bool:
    if actual is None:
        return False
    if isinstance(actual, (list, tuple, set)):
        return _norm(value, ic) in [_norm(a, ic) for a in actual]
    if isinstance(actual, dict):
        return _norm(value, ic) in [_norm(k, ic) for k in actual]
    if isinstance(actual, str) and isinstance(value, str):
        return _norm(value, ic) in _norm(actual, ic)
    return False


def evaluate(cond: dict, resource: dict, now: datetime | None = None) -> bool:
    """Return True when the condition matches the resource."""
    if "all" in cond:
        return all(evaluate(c, resource, now) for c in cond["all"])
    if "any" in cond:
        return any(evaluate(c, resource, now) for c in cond["any"])
    if "not" in cond:
        return not evaluate(cond["not"], resource, now)
    return _leaf(cond, resource, now)


def _leaf(leaf: dict, resource: dict, now: datetime | None) -> bool:
    op = leaf["op"]
    ic = bool(leaf.get("ignore_case", False))
    actual = get_path(resource, leaf["attr"])
    value = leaf.get("value")

    if op == "exists":
        return is_present(actual)
    if op == "not_exists":
        return not is_present(actual)

    if op in OPS_NESTED:
        where = leaf["where"]
        if not isinstance(actual, list):
            return op == "none_match"
        hits = [evaluate(where, el, now) for el in actual]
        if op == "any_match":
            return any(hits)
        if op == "all_match":
            return all(hits)
        return not any(hits)

    if op == "eq":
        return _norm(actual, ic) == _norm(value, ic)
    if op == "ne":
        return _norm(actual, ic) != _norm(value, ic)
    if op == "in":
        return _norm(actual, ic) in [_norm(v, ic) for v in (value or [])]
    if op == "not_in":
        return _norm(actual, ic) not in [_norm(v, ic) for v in (value or [])]
    if op == "intersects":
        if not isinstance(actual, list):
            return False
        left = {_norm(a, ic) for a in actual if not isinstance(a, (dict, list))}
        return bool(left & {_norm(v, ic) for v in (value or [])})
    if op == "contains":
        return _contains(actual, value, ic)
    if op == "not_contains":
        return not _contains(actual, value, ic)
    if op == "starts_with":
        return isinstance(actual, str) and _norm(actual, ic).startswith(_norm(value, ic))
    if op == "ends_with":
        return isinstance(actual, str) and _norm(actual, ic).endswith(_norm(value, ic))
    if op == "matches":
        return actual is not None and bool(_regex(value, ic).search(str(actual), timeout=0.05))
    if op == "not_matches":
        return actual is None or not _regex(value, ic).search(str(actual), timeout=0.05)
    if op in ("gt", "gte", "lt", "lte"):
        a, b = _num(actual), _num(value)
        if a is None or b is None:
            return False
        return {"gt": a > b, "gte": a >= b, "lt": a < b, "lte": a <= b}[op]
    if op in ("older_than_days", "newer_than_days"):
        dt = _parse_dt(actual)
        if dt is None:
            return False
        age_days = ((now or datetime.now(timezone.utc)) - dt).total_seconds() / 86400
        return age_days > float(value) if op == "older_than_days" else age_days < float(value)
    raise ValueError(f"unknown operator: {op}")
