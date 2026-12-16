from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace as NS
from unittest.mock import Mock

import pytest
from borneo.exception import OperationThrottlingException

from guard import status
from guard.cis_rules import sources
from guard.collectors.base import Collector
from guard.context import OciContext
from guard.db import client


def test_ddl_budget_is_shared_and_retries_are_bounded(monkeypatch):
    now = [0.0]
    clock = NS(monotonic=lambda: now[0], sleep=lambda s: now.__setitem__(0, now[0] + s))
    monkeypatch.setattr(client, "time", clock)
    monkeypatch.setattr(client, "_next_ddl", 0)
    monkeypatch.setattr(client.random, "uniform", lambda a, b: 0)
    handle = Mock()
    first, second = client.Db(handle, "a"), client.Db(handle, "b")
    for db in (first, second, first, second, first):
        db.execute_ddl("CREATE TABLE IF NOT EXISTS t (id INTEGER, PRIMARY KEY(id))")
    assert now[0] == 64
    handle.do_table_request.side_effect = [OperationThrottlingException("limit"), None]
    first.execute_ddl("CREATE INDEX IF NOT EXISTS ix ON t (id)")
    assert now[0] == 96
    handle.do_table_request.reset_mock()
    handle.do_table_request.side_effect = OperationThrottlingException("limit")
    with pytest.raises(OperationThrottlingException):
        second.execute_ddl("DROP INDEX IF EXISTS ix ON t")
    assert handle.do_table_request.call_count == 5
    handle.do_table_request.side_effect = ValueError("syntax")
    with pytest.raises(ValueError):
        first.execute_ddl("invalid")
    assert handle.do_table_request.call_count == 6


def test_worker_releases_all_pools_and_opens_fresh_clients():
    ctx = OciContext({}, None, "tenant", "home")
    factory = Mock(side_effect=lambda *a, **k: Mock())
    clients = [ctx.client(factory, r) for r in ("home", "remote")]
    assert ctx.client(factory) is clients[0]
    ctx.close_clients()
    for c in clients:
        c.base_client.session.close.assert_called_once()
    assert ctx.client(factory) is not clients[0]


def test_parallel_lookup_shared_and_failure_expires_with_collector():
    lookup = Mock(side_effect=[RuntimeError("unavailable"), "namespace"])
    collector = Collector(None, "region", None)

    def run(_):
        with pytest.raises(RuntimeError):
            collector.cached("namespace", lookup)

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(run, range(69)))
    assert lookup.call_count == 1
    assert Collector(None, "region", None).cached("namespace", lookup) == "namespace"


def test_subscription_stops_on_first_positive_and_preserves_timeout():
    ctx = NS(tenancy_id="root", tree=NS(by_id={"other": None}), time_remaining=lambda: 1,
             client=Mock(), list_all=Mock(return_value=[NS(lifecycle_state="ACTIVE")]))
    assert sources.has_active_subscription(ctx, "home")
    assert ctx.list_all.call_count == 1
    ctx.time_remaining = lambda: 0
    with pytest.raises(TimeoutError):
        sources.has_active_subscription(ctx, "home")


def test_repeated_vault_errors_keep_each_scope_and_request_id():
    errors = [dict(code="NotAuthorizedOrNotFound", operation="list_keys", resource_id="vault-one",
                   request_id=f"req-{i}", compartment_id=f"comp-{i}") for i in range(3)]
    jobs = [("kms.json", dict(errors=errors, resource_type="kms_key", region="region")),
            ("object.json", dict(errors=[{"error": "RequestException: Too many open files"}],
                                 resource_type="object_storage_bucket", region="region"))]
    store = NS(get_json=lambda key: {"run_id": "20261216-run"} if key == status.LAST_FULL else [],
               iter_json_objects=lambda prefix: jobs)
    report = status.scan_errors(NS(store=store))
    assert report["total"] == 4
    vault, pools = report["groups"]
    assert vault["kind"].startswith("Vault keys unavailable")
    assert {e["request_id"] for e in vault["entries"]} == {"req-0", "req-1", "req-2"}
    assert pools["category"] == "Scan framework"
