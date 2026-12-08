"""The v3 table and index statements, read from schema.json (shared with terraform/nosql_v3.tf)."""
from __future__ import annotations

import json
from pathlib import Path

SCHEMA = json.loads((Path(__file__).with_name("schema.json")).read_text(encoding="utf-8"))


def statements(prefix: str) -> list[str]:
    """CREATE statements in dependency order: parents before children, tables before indexes."""
    out = [t["ddl"].replace("{p}", prefix).replace("CREATE TABLE", "CREATE TABLE IF NOT EXISTS", 1)
           for t in SCHEMA["tables"]]
    for table, indexes in SCHEMA["indexes"].items():
        out += [f"CREATE INDEX IF NOT EXISTS {name} ON {prefix}_{table} ({', '.join(cols)})"
                for name, cols in indexes.items()]
    return out


def drop_statements(prefix: str) -> list[str]:
    """Children before parents. Only used by tests and local development."""
    return [f"DROP TABLE IF EXISTS {prefix}_{t['name']}" for t in reversed(SCHEMA["tables"])]


def create(db) -> None:
    for statement in statements(db.prefix):
        db.execute_ddl(statement)
