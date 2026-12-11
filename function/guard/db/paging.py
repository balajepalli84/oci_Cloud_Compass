"""Stateless paging along an index (keyset pagination) with signed cursors.

A Plan names one index and how a page is ordered: the index columns fixed by equality, then the sort
columns, ending with the primary key so the order is total. The next page starts strictly after the last
row's sort values, so no state is kept between requests and a function can serve any page.

The cursor is signed and bound to the tenant, table, index and filters, so a client cannot read another
tenant's rows or change the query by editing it.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from functools import lru_cache
from dataclasses import dataclass

from .schema import SCHEMA

@lru_cache(maxsize=1)
def _cursor_key():
    secret_id = os.environ.get("COMPASS_CURSOR_SECRET_ID")
    if secret_id:
        import oci
        signer = oci.auth.signers.get_resource_principals_signer()
        client = oci.secrets.SecretsClient({"region": signer.region}, signer=signer)
        bundle = client.get_secret_bundle(secret_id, stage="CURRENT").data
        key = base64.b64decode(bundle.secret_bundle_content.content, validate=True)
        if len(key) < 32:
            raise ValueError("Invalid cursor signing key in Vault")
        return key
    if os.environ.get("V3_READ") == "true":
        raise RuntimeError("Configure the cursor signing secret for v3 reads")
    return secrets.token_bytes(32)


MAX_LIMIT = 200
PRIMARY_KEYS = {
    "resource": ("tid", "rkey"),
    "resource.finding": ("tid", "rkey", "fid"),
    "resource.event": ("tid", "rkey", "rtime", "eid"),
    "resource.change": ("tid", "rkey", "rtime", "cid"),
}
# NoSQL's ordered merge requires the complete physical index order, including
# primary-key columns repeated after the declared secondary-index columns.
INDEX_ORDER = {name: (*columns, *PRIMARY_KEYS[table])
               for table, indexes in SCHEMA["indexes"].items() for name, columns in indexes.items()}


@dataclass(frozen=True)
class Plan:
    index: str | None
    equal: tuple[str, ...]          # columns after tid, compared with "=" (facets[] with "=any")
    order: tuple[str, ...]          # sort columns after the equal ones; must end with the primary key
    descending: bool = False

    @property
    def multikey(self) -> bool:
        # A multikey index cannot supply the order, so the SDK sorts the matching rows itself.
        return "facets[]" in self.equal


def page(db, table: str, plan: Plan, tid: str, equal: dict, *, filters=(), cursor: str | None = None,
         limit: int = 50, columns: str = "*") -> tuple[list[dict], str | None]:
    """One page of rows and the cursor for the next page (None when there is no more)."""
    limit = max(1, min(int(limit), MAX_LIMIT))
    scope = _scope(tid, table, plan, equal, filters)
    binds, where = {"tid": tid}, ["t.tid = $tid"]
    for column in plan.equal:
        name = "facet" if column == "facets[]" else column
        binds[name] = equal[name]
        where.append(f"t.facets[] =any ${name}" if column == "facets[]" else f"t.{column} = ${name}")
    for clause, values in filters:
        where.append(clause)
        binds.update(values)
    if cursor:
        clause, values = _after(plan, decode(cursor, scope))
        where.append(clause)
        binds.update(values)
    direction = " DESC" if plan.descending else ""
    sort = ("tid", *plan.equal, *plan.order) if plan.index is None else (
        ("tid", *plan.order) if plan.multikey else INDEX_ORDER[plan.index])
    hint = f"/*+ FORCE_INDEX({table} {plan.index}) */ " if plan.index else ""
    sql = (f"SELECT {hint}{columns} FROM {table} t "
           f"WHERE {' AND '.join(where)} ORDER BY {', '.join(f't.{c}{direction}' for c in sort)} LIMIT {limit + 1}")
    # The distributed merge can otherwise prefetch megabytes per shard for
    # a single screen. Wider reads suit residual text searches and full sorts.
    residual_search = any("contains(" in clause for clause, _ in filters)
    read_budget = None if plan.multikey or residual_search else 16
    rows = db.query(sql, binds, max_read_kb=read_budget)
    if len(rows) <= limit:
        return rows, None
    rows = rows[:limit]
    return rows, encode([rows[-1][c] for c in plan.order], scope)


def _after(plan: Plan, values: list) -> tuple[str, dict]:
    """(a, b, c) > (x, y, z) written as nested OR/AND; '<' when descending."""
    if len(values) != len(plan.order):
        raise ValueError("Invalid cursor.")
    op = "<" if plan.descending else ">"
    binds = {f"k{i}": v for i, v in enumerate(values)}
    clause = f"t.{plan.order[-1]} {op} $k{len(values) - 1}"
    for i in range(len(values) - 2, -1, -1):
        column = plan.order[i]
        clause = f"(t.{column} {op} $k{i} OR (t.{column} = $k{i} AND {clause}))"
    return clause, binds


def _scope(tid, table, plan, equal, filters) -> str:
    return json.dumps([tid, table, plan.index, sorted(equal.items()), [sorted(v.items()) for _, v in filters]],
                      default=str, separators=(",", ":"))


def encode(values: list, scope: str) -> str:
    body = base64.urlsafe_b64encode(json.dumps(values, separators=(",", ":")).encode()).decode().rstrip("=")
    return f"{body}.{_sign(body, scope)}"


def decode(token: str, scope: str) -> list:
    body, _, mac = (token or "").partition(".")
    if len(token) > 2048 or not hmac.compare_digest(mac, _sign(body, scope)):
        raise ValueError("Invalid cursor.")
    values = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    if not isinstance(values, list):
        raise ValueError("Invalid cursor.")
    return values


def _sign(body: str, scope: str) -> str:
    return hmac.new(_cursor_key(), f"{scope}\n{body}".encode(), hashlib.sha256).hexdigest()[:32]
