"""A thin wrapper over the Oracle NoSQL Python SDK (borneo).

Only this module imports borneo. Repositories call:
  query(sql, binds)     prepared statement; DECLARE is generated from the bind types
  get(table, key)       absolute-consistency read, returns (row, version)
  write(ops)            one operation, or several sharing a shard key as one atomic WriteMultiple
"""
from __future__ import annotations

import logging
import os
import random
import threading
import time
from dataclasses import dataclass

from borneo import (Consistency, GetRequest, NoSQLHandle, NoSQLHandleConfig, PrepareRequest, PutOption,
                    PutRequest, QueryRequest, TableRequest, TimeToLive, WriteMultipleRequest)
from borneo.exception import InvalidAuthorizationException, OperationThrottlingException

_TYPES = ((bool, "BOOLEAN"), (int, "LONG"), (float, "DOUBLE"), (str, "STRING"))


@dataclass
class Put:
    table: str
    row: dict
    if_absent: bool = False
    match_version: object | None = None     # a borneo Version from Db.get
    ttl_days: int | None = None
    required: bool = True          # False: a failure (for example an existing row) does not abort the batch

    def request(self) -> PutRequest:
        req = PutRequest().set_table_name(self.table).set_value(self.row)
        if self.if_absent:
            req.set_option(PutOption.IF_ABSENT)
        elif self.match_version is not None:
            req.set_option(PutOption.IF_VERSION).set_match_version(self.match_version)
        if self.ttl_days:
            req.set_ttl(TimeToLive.of_days(self.ttl_days))
        return req


# Share the cloud DDL budget across Db instances within a process.
_ddl_lock = threading.Lock()
_next_ddl = 0.0


class Db:
    def __init__(self, handle: NoSQLHandle, prefix: str, fresh_handle=None, *, local=False):
        self._local = local
        if not prefix.replace("_", "").isalnum():
            raise ValueError("Invalid table prefix.")
        self.handle, self.prefix = handle, prefix
        self._fresh_handle = fresh_handle
        self._prepared: dict[str, object] = {}

    def table(self, name: str) -> str:
        return f"{self.prefix}_{name}"

    def query(self, sql: str, binds: dict | None = None, *, max_read_kb: int | None = None) -> list[dict]:
        binds = binds or {}
        statement = _declare(binds) + sql
        prepared = self._prepared.get(statement)
        if prepared is None:
            prepared = self.handle.prepare(PrepareRequest().set_statement(statement)).get_prepared_statement()
            self._prepared[statement] = prepared
        bound = prepared.copy_statement()
        for name, value in binds.items():
            bound.set_variable(f"${name}", value)
        request, rows = QueryRequest().set_prepared_statement(bound), []
        if max_read_kb is not None:
            request.set_max_read_kb(max_read_kb)
        while True:
            rows.extend(_plain(row) for row in self.handle.query(request).get_results())
            if request.is_done():
                return rows

    def query_with_auth_retry(self, sql: str, binds: dict) -> list[dict]:
        try:
            return self.query(sql, binds)
        except InvalidAuthorizationException as error:
            if self._fresh_handle is None or not str(error).startswith("NotAuthenticated"):
                raise
        # Restart the read with a new signer and prepared statement so no rows from
        # an interrupted query are duplicated and the signing cache is bypassed.
        logging.getLogger(__name__).warning("Retrying a NoSQL read after a rejected request signature")
        handle = self._fresh_handle()
        try:
            return Db(handle, self.prefix).query(sql, binds)
        finally:
            handle.close()

    def get(self, table: str, key: dict) -> tuple[dict | None, bytes | None]:
        result = self.handle.get(GetRequest().set_table_name(table).set_key(key)
                                 .set_consistency(Consistency.ABSOLUTE))
        value = result.get_value()
        return (_plain(value), result.get_version()) if value is not None else (None, None)

    def write(self, ops: list[Put]) -> bool:
        """True when every required operation succeeded. Multiple operations must share one shard key."""
        pages = getattr(self,"pages",None)
        receipt = pages.receipt(ops) if pages else None
        if receipt:
            ops = [*ops,receipt]
        if len(ops) == 1:
            return self.handle.put(ops[0].request()).get_version() is not None
        batch = WriteMultipleRequest()
        for op in ops:
            batch.add(op.request(), op.required)
        saved = self.handle.write_multiple(batch).get_success()
        if saved and receipt:
            try:
                pages.deliver(receipt.row)
            except Exception:
                logging.getLogger(__name__).exception("Page delivery queued for retry")
        return saved

    def execute_ddl(self, statement: str) -> None:
        global _next_ddl

        def submit():
            self.handle.do_table_request(TableRequest().set_statement(statement), 60_000, 500)

        if self._local:
            return submit()
        with _ddl_lock:
            for attempt in range(5):
                delay = _next_ddl - time.monotonic()
                if delay > 0:
                    time.sleep(delay)
                _next_ddl = time.monotonic() + 16
                try:
                    return submit()
                except OperationThrottlingException:
                    if attempt == 4:
                        raise
                    _next_ddl = time.monotonic() + min(16 * 2**attempt, 64) + random.uniform(0, 3)


def _declare(binds: dict) -> str:
    if not binds:
        return ""
    parts = []
    for name in sorted(binds):
        if not name.isidentifier():
            raise ValueError("Invalid bind name.")
        kind = next((t for py, t in _TYPES if type(binds[name]) is py), None)
        if kind is None:
            raise TypeError(f"Unsupported bind type for {name}")
        parts.append(f"${name} {kind};")
    return "DECLARE " + " ".join(parts) + " "


def _plain(value):
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_plain(v) for v in value]
    return value


def connect(prefix: str, *, endpoint: str | None = None, region: str | None = None,
            compartment: str | None = None, profile: str = "DEFAULT", timeout_ms: int | None = None) -> Db:
    """Local store when an http endpoint is given, otherwise OCI with resource principals inside a
    function or the OCI config file elsewhere."""
    from .backend import selected_mysql
    if selected_mysql():
        from .mysql import MySQL
        return MySQL(prefix)
    endpoint = endpoint or os.environ.get("COMPASS_NOSQL_ENDPOINT")
    local = endpoint and endpoint.startswith("http://")
    resource_principal = not local and bool(os.environ.get("OCI_RESOURCE_PRINCIPAL_VERSION"))

    def open_handle():
        if local:
            from borneo.kv import StoreAccessTokenProvider
            config = NoSQLHandleConfig(endpoint).set_authorization_provider(StoreAccessTokenProvider())
        else:
            from borneo.iam import SignatureProvider
            auth = (SignatureProvider.create_with_resource_principal() if resource_principal
                    else SignatureProvider(profile_name=profile))
            config = NoSQLHandleConfig(endpoint or region).set_authorization_provider(auth)
            if compartment:
                config.set_default_compartment(compartment)
        # The SDK's default file logger tries to write in the read-only Functions runtime.
        config.set_logger(logging.getLogger("guard.nosql"))
        if timeout_ms is not None:
            config.set_timeout(timeout_ms)
        return NoSQLHandle(config)

    return Db(open_handle(), prefix, fresh_handle=open_handle if resource_principal else None, local=bool(local))
