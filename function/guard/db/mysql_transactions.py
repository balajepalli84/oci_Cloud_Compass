"""Atomic writes, optimistic concurrency and synchronous dashboard projections."""
import json
import time
import uuid
from datetime import datetime, timedelta

import pymysql

from .mysql_sql import SCHEMA, conditional_update_sql, physical, upsert_sql


class Conflict(Exception):
    pass


def exists_for_update(cur, source, table, key):
    # Keep the lock on expired rows so conditional replacement is atomic.
    where = " AND ".join(f"`{k}`=%s" for k in key)
    cur.execute(f"SELECT expires_at FROM {physical(table)} "
                f"WHERE source_id=%s AND {where} FOR UPDATE", [source, *key.values()])
    row = cur.fetchone()
    return row is not None and (not row["expires_at"] or row["expires_at"] > datetime.utcnow())


def conflict(op):
    if op.required:
        raise Conflict()
    return False


def put(cur, source, op, version, expiry):
    meta = SCHEMA[op.table]
    columns = meta["columns"]
    if op.row.keys() - set(columns):
        raise ValueError("Unknown column in " + op.table)
    key = {k: op.row[k] for k in meta["keys"]}
    if op.if_absent and exists_for_update(cur, source, op.table, key):
        return conflict(op)
    values = []
    for col in columns:
        if op.match_version is not None and col in key:
            continue
        value = op.row.get(col)
        if value is not None and col in meta["structured"]:
            value = json.dumps(value, allow_nan=False, separators=(",", ":"))
        values.append(value)
    if op.match_version is not None:
        # A migrated row has SQL NULL until its first runtime write.
        expected = None if op.match_version == bytes(16) else bytes(op.match_version)
        cur.execute(conditional_update_sql(op.table),
                    [version, expiry, *values, source, *key.values(), expected])
        return cur.rowcount == 1 or conflict(op)
    cur.execute(upsert_sql(op.table), [source, version, expiry, *values])
    return True


def commit(conn, source, ops, pages):
    from .client import Put
    version = uuid.uuid4().bytes
    for attempt in range(4):
        conn.begin()
        try:
            with conn.cursor(pymysql.cursors.DictCursor) as cur:
                for op in ops:
                    days = op.ttl_days or SCHEMA[op.table]["ttl"]
                    expiry = datetime.utcnow() + timedelta(days=days) if days else None
                    saved = put(cur, source, op, version, expiry)
                    if saved and pages and op.table in pages.tables:
                        dest = pages.tables[op.table][0]
                        put(cur, source, Put(dest, op.row), version, expiry)
            conn.commit()
            return version
        except Conflict:
            conn.rollback()
            return None
        except pymysql.OperationalError as exc:
            conn.rollback()
            if exc.args[0] not in (1205, 1213) or attempt == 3:
                raise
            time.sleep(.02 * 2**attempt)
        except Exception:
            conn.rollback()
            raise
