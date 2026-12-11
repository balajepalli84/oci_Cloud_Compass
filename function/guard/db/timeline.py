"""Newest-first lists of resource child rows keyed by reversed time: Activity events and configuration changes."""
from __future__ import annotations

from . import keys
from .paging import Plan, page


def plans(prefix: str, id_column: str, indexes: dict[str, str]) -> dict[str, Plan]:
    """`indexes` maps a filter name to its index column, e.g. {"service": "service"}."""
    order = ("rtime", "rkey", id_column)
    out = {"time": Plan(f"{prefix}_time", (), order), "facet": Plan(f"{prefix}_facet", ("facets[]",), order),
           "resource": Plan(None, ("rkey",), ("rtime", id_column))}
    out.update({by: Plan(f"{prefix}_{suffix}", (column,), order) for by, (suffix, column) in indexes.items()})
    return out


class Timeline:
    def __init__(self, db, child: str, plans_by_filter: dict[str, Plan]):
        self.db, self.table, self.plans = db, db.table(f"resource.{child}"), plans_by_filter

    def list(self, tid: str, *, by: str = "time", value: str | None = None, facets=(), since_ms: int | None = None,
             until_ms: int | None = None, cursor=None, limit=50, change_window=None):
        plan, facets = self.plans[by], list(facets)
        equal = {}
        if by == "facet":
            equal["facet"] = value or facets.pop(0)
        elif by == "resource":
            equal["rkey"] = keys.rkey(value)
        elif by != "time":
            column = plan.equal[0]
            equal[column] = keys.short(value) if column.endswith("_key") else value   # OCIDs are hashed in keys
        filters = [(f"t.facets[] =any $f{i}", {f"f{i}": tag}) for i, tag in enumerate(facets)]
        if change_window is not None:
            start, end = change_window
            filters.append(("t.changed_at >= $start AND t.changed_at <= $end", {"start": start, "end": end}))
        if until_ms is not None:
            filters.append(("t.rtime >= $newest", {"newest": keys.reverse(until_ms)}))
        if since_ms is not None:
            filters.append(("t.rtime <= $oldest", {"oldest": keys.reverse(since_ms)}))
        return page(self.db, self.table, plan, keys.tenant(tid), equal, filters=filters, cursor=cursor, limit=limit)
