import json
from types import SimpleNamespace

from guard import admin
from guard.audit_detections import record
from guard.store import MemoryStore


def test_submission_needs_a_second_subject_and_approved_bytes():
    store = MemoryStore("config")
    store.put("rules.json", json.dumps({"version": "1.0", "rules": []}))
    svc = SimpleNamespace(config_store=store, config_object="rules.json", custom_store=MemoryStore("code"),
                          audit_store=MemoryStore("audit"), history_store=MemoryStore("history"))
    code = 'from guard.plugin_api import scan_check\n@scan_check("demo")\ndef scan(ctx):\n    return []\n'

    def post(subject, **request):
        status, _, raw = admin.serve(svc, "POST", "/admin/api/admin/custom",
                                     {"x-admin-user": subject}, json.dumps(request).encode())
        return status, json.loads(raw)

    status, result = post("submitter", action="upload", name="demo", code=code, rule={"id": "CUS-900", "name": "Demo", "severity": "LOW"})
    assert status == 202, result
    assert not store.get_json("rules.json").get("custom_checks")
    review = {"action": "approve", "file": result["file"], "sha256": result["sha256"]}
    assert post("submitter", **review)[0] == 403
    assert post("reviewer", **{**review, "sha256": "0"*64})[0] == 409
    assert post("reviewer", **review)[0] == 200
    entry, = store.get_json("rules.json")["custom_checks"]
    assert (entry["submitted_by"], entry["approved_by"]) == ("submitter", "reviewer")
    assert not store.get_json("rules.json")["pending_custom_checks"]
    assert post("reviewer", **review)[0] == 409


def test_release_alert_is_scoped_and_deduplicated(monkeypatch):
    monkeypatch.setenv("DATA_COMPARTMENT", "comp")
    monkeypatch.setenv("COMPASS_RELEASE_BUCKET", "release")
    store = MemoryStore("activity")
    event = {"source": "events-service", "event_id": "evt", "event_time": "2026-12-07T09:12:00Z",
             "event_type": "com.oraclecloud.objectstorage.updateobject", "compartment_id": "comp",
             "details": {"bucketName": "release"}}
    assert record(store, {**event, "compartment_id": "other"}, lambda: {}) == 0
    assert record(store, event, lambda: {}) == 1
    assert record(store, event, lambda: {}) == 0
    assert len(store.list("portal-alerts/")) == 1
