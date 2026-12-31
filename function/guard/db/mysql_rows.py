"""Keep the old document and fleet entry points during the relational transition."""
import re
from types import SimpleNamespace

from .client import Put
from .mysql import MySQL, SCHEMA, Version


class Rows:
    def __init__(self, db=None):
        self.db = db or MySQL("compass_v3")

    def get_row(self, table, keys, **kwargs):
        key = dict(item.split(":", 1) for item in keys)
        if "segment" in key:
            key["segment"] = int(key["segment"])
        row, version = self.db.get(table, key)
        return SimpleNamespace(data=SimpleNamespace(value=row), headers={"etag": version.hex() if version else None})

    def update_row(self, table, details, if_match=None):
        if details.option == "IF_PRESENT" and not if_match:
            raise ValueError("Missing version")
        op = Put(table, details.value, if_absent=details.option == "IF_ABSENT",
                 match_version=Version.fromhex(if_match) if if_match else None, ttl_days=details.ttl)
        version = self.db.commit([op])
        return SimpleNamespace(status=200 if version else 412, data=SimpleNamespace(version=version))

    def query(self, request, *, limit=500, page=None):
        sql = request.statement[request.statement.index("SELECT "):]
        binds = {k.lstrip("$"): v for k, v in (request.variables or {}).items()}
        headers = {}
        if " LIMIT " in sql:
            rows = self.db.query(sql, binds)
        else:
            table = re.search(r" FROM ([\w.]+)", sql)[1]
            order = ",".join("t." + col for col in SCHEMA[table]["keys"])
            limit = min(1000, max(1, int(limit)))
            offset = int(page or 0)
            if offset < 0:
                raise ValueError("Invalid page")
            # A registry read has no predicate. The repository dialect requires
            # WHERE before ORDER BY, and still applies source and expiry filters.
            if not re.search(r"\sWHERE\s", sql):
                sql += " WHERE 1=1"
            rows = self.db.query(f"{sql} ORDER BY {order} LIMIT {limit+1} OFFSET {offset}", binds)
            if len(rows) > limit:
                headers["opc-next-page"] = str(offset+limit)
                rows = rows[:limit]
        return SimpleNamespace(data=SimpleNamespace(items=rows), headers=headers)
