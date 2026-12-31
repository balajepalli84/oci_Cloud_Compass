from types import SimpleNamespace
import json

import pytest

from guard import admin, runtime, scan_outcome, viewer
from guard.ruleset import RuleSet
from guard.store import MemoryStore


def test_toggle_roundtrip_keeps_valid_history():
    svc = SimpleNamespace(config_store=MemoryStore("config"), config_object="rules.json",
                          custom_store=MemoryStore("code"), audit_store=MemoryStore("audit"))
    rule = {"id": "GOV-001", "name": "Tags", "plugin": "required_tags",
            "resource_type": "compartment", "severity": "LOW", "settings": {"required": ["freeform:CostCenter"]}}
    svc.config_store.put("rules.json", json.dumps({"version": "1.0", "rules": [rule]}))
    for enabled, count in [(False, 1), (True, 1), (False, 2)]:
        raw, etag = svc.config_store.get_with_etag("rules.json")
        doc = json.loads(raw)
        doc["rules"][0]["enabled"] = enabled
        code, _, body = admin.serve(svc, "PUT", "/admin/api/admin/rules", {"x-admin-user": "owner"},
                                    json.dumps({"doc": doc, "etag": etag}).encode())
        assert code == 200, body
        stored = svc.config_store.get_json("rules.json")
        RuleSet.from_dict(stored)
        assert len(stored["rules"][0]["disable_events"]) == count


def test_rejected_scan_is_public_until_recovery(monkeypatch):
    svc = SimpleNamespace(store=MemoryStore("data"), time_budget=300)
    monkeypatch.setenv("FN_ROLE", "orchestrator")
    monkeypatch.setattr(runtime, "_services", lambda role: svc)
    monkeypatch.setattr(runtime, "_dispatch", lambda *args: {"status": "invalid_config", "errors": ["private"]})
    with pytest.raises(scan_outcome.ScanRejected):
        runtime.handle({})
    assert svc.store.get_json("status/functions/orchestrator/failed.json")
    assert not svc.store.get_json("status/functions/orchestrator/completed.json")
    def read():
        code, _, body = viewer.serve(svc, "GET", "/viewer/api/data?part=scan-outcome")
        assert code == 200 and "private" not in body
        return json.loads(body)
    failure = read()
    assert failure["failure"] == "validation"
    scan_outcome.finish(svc, {"only_rule": "X"}, {"status": "dispatched"})
    assert read() == failure
    scan_outcome.finish(svc, {}, {"status": "dispatching"})
    assert read()["failure"] is None


def test_snapshot_preserves_tags_and_lifecycle():
    from guard.changes import snapshot_fields
    data = {"etag": "1", "time_updated": "today", "lifecycle_state": "ACTIVE", "tags": {"etag": "user"}}
    assert snapshot_fields(data, []) == {"lifecycle_state": "ACTIVE", "tags": {"etag": "user"}}
    assert scan_outcome.artifact_hash(data) == scan_outcome.artifact_hash(dict(reversed(data.items())))
