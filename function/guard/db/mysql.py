"""MySQL implementation of the Compass repository interface."""
import os
from datetime import datetime

import pymysql

from .mysql_connection import close_connection, connection, tls_context
from .mysql_sql import SCHEMA, compile_select, decode, physical, quoted
from . import mysql_transactions


class Version(bytes):
    def get_bytes(self):
        return bytes(self)


class MySQL:
    def __init__(self, prefix, session=connection, source=None):
        self.prefix = prefix
        self.session = session
        self.source = source or os.environ["COMPASS_DB_SOURCE"]
        self.handle = self  # Existing runtime closes db.handle after a scheduled drain.

    def close(self):
        close_connection()

    def table(self, name):
        return self.prefix + "_" + name

    def _read(self, cur, table, key):
        meta = SCHEMA[table]
        keys = meta["keys"]
        if set(keys) != set(key):
            raise ValueError("Incomplete or invalid primary key")
        where = " AND ".join(f"`{k}`=%s" for k in keys)
        cur.execute(f"SELECT {quoted(meta['columns'])},write_version,expires_at FROM {physical(table)} "
                    f"WHERE source_id=%s AND {where}",
                    [self.source, *(key[k] for k in keys)])
        row = cur.fetchone()
        if not row or (row["expires_at"] and row["expires_at"] <= datetime.utcnow()):
            return None, None
        row.pop("expires_at")
        version = Version(row.pop("write_version") or bytes(16))
        return decode(meta, row), version

    def get(self, table, key):
        with self.session().cursor(pymysql.cursors.DictCursor) as cur:
            return self._read(cur, table, key)

    def write(self, ops):
        return bool(self.commit(ops))

    def commit(self, ops):
        return mysql_transactions.commit(self.session(), self.source, ops, getattr(self, "pages", None))

    def query(self, sql, binds=None, *, max_read_kb=None):
        table, statement, args = compile_select(sql, binds or {}, self.source)
        with self.session().cursor(pymysql.cursors.DictCursor) as cur:
            cur.execute(statement, args)
            return [decode(SCHEMA[table], row) for row in cur.fetchall()]

    query_with_auth_retry = query
