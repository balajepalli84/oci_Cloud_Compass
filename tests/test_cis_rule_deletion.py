import json
from types import SimpleNamespace

from guard import admin
from guard.store import MemoryStore


def test_admin_can_disable_cis_and_delete_custom_but_cannot_delete_cis():
    store = MemoryStore("rules")
    def rule(rule_id):
        return {"id": rule_id, "name": rule_id, "resource_type": "compute_instance", "severity": "LOW",
                "violation_when": {"attr": "lifecycle_state", "op": "eq", "value": "RUNNING"}}

    doc = {"version": "1.0", "rules": [rule("CIS-1.1"), rule("CUSTOM-1")]}
    store.put("rules.json", json.dumps(doc))
    svc = SimpleNamespace(config_store=store, config_object="rules.json", audit_store=MemoryStore("audit"))

    def save(rules):
        _, etag = admin._read(svc)
        body = {"doc": {**doc, "rules": rules}, "etag": etag}
        return admin.serve(svc, "PUT", "/viewer/api/admin/rules", {"x-admin-user": "tester"},
                           json.dumps(body).encode())

    status, _, body = save([doc["rules"][1]])
    assert status == 422 and "CIS-1.1" in body
    assert admin._read(svc)[0] == doc
    disabled = {**doc["rules"][0], "enabled": False}
    assert save([disabled])[0] == 200
    assert admin._read(svc)[0]["rules"] == [disabled]
