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


def test_missing_vault_requires_positive_deletion_evidence(monkeypatch):
    from guard.collectors import security
    from guard.findings import deletion_update

    vault = NS(id="v", display_name="vault", compartment_id="c", time_created=None,
               lifecycle_state="DELETED", vault_type="DEFAULT", management_endpoint=None)
    api = Mock()
    api.list_vaults.return_value = NS(data=[], next_page=None)
    api.get_vault.return_value = NS(data=vault)
    monkeypatch.setattr(security, "oci", Mock())
    collector = security.Vault(Mock(), "region", NS(by_id={}), prune=False)
    collector.ctx.client.return_value = api
    old = {"compartment_id": "c", "resource_id": "v"}
    collector.previous = [old, old]
    assert collector.collect_compartment(NS(id="c"))[0][0]["lifecycle_state"] == "DELETED"
    api.get_vault.assert_called_once_with("v")
    collector.tree.get = lambda cid: NS(id=cid)
    assert collector.collect(["c"]) == ([], [])
    assert deletion_update(old, collector.deletions, {}, "now")["status"] == "NOT_FOUND"
    assert deletion_update(dict(old, compartment_id="other"), collector.deletions, {}, "now") is None
    error = {"resource_id": "v", "compartment_id": "c", "code": "NotAuthorizedOrNotFound", "http_status": "404"}
    collector.resource_result = Mock(return_value=(None, error))
    assert collector.collect(["c"]) == ([], [error])
    assert not collector.deletions


def test_vault_and_key_deletions_stay_distinct(monkeypatch):
    from guard.collectors import security
    from guard.findings import deletion_update, diff

    monkeypatch.setattr(security, "oci", Mock())
    api = Mock()
    api.search_resources.return_value = NS(data=[], next_page=None)
    vault = NS(id="v", compartment_id="parent", lifecycle_state="PENDING_DELETION",
               time_of_deletion="2027-01-05T00:00:00Z", management_endpoint="endpoint")
    api.get_vault.return_value = NS(data=vault)
    key = NS(id="key", compartment_id="child", lifecycle_state="PENDING_DELETION",
             time_of_deletion="2027-01-02T00:00:00Z")
    api.list_keys.return_value = NS(data=[key], next_page=None)
    current = {"finding": {"resource_type": "kms_key", "resource_id": "key", "compartment_id": "child",
                           "rule_id": "r", "resource": {"vault_id": "v"}}}
    old = diff(current, {}, {"r"}, set(), "then")[2]["finding"]
    assert old["vault_id"] == "v"
    for state in ("PENDING_DELETION", "DELETED", "ACTIVE"):
        vault.lifecycle_state = state
        collector = security.KmsKey(Mock(), "region", NS(get=lambda cid: NS(id=cid)), prune=False)
        collector.ctx.client.return_value = api
        collector.previous = [old]
        assert collector.collect(["child"]) == ([], [])
        update = deletion_update(old, collector.deletions, collector.vault_deletions, "now")
        assert update["status"] == "NOT_CHECKED"
        if state == "ACTIVE":
            assert update["scan_evidence"]["configuration"]["time_of_deletion"] == key.time_of_deletion
        else:
            api.list_keys.assert_not_called()
            assert update["scan_evidence"]["vault"]["lifecycle_state"] == state
        api.get_key.assert_not_called()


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
