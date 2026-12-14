import json
from urllib.parse import parse_qs, urlsplit

from guard.alert_hub import publish
from guard.findings import format_notification
from guard.store import MemoryStore


def test_notifications_link_to_the_exact_finding(monkeypatch):
    monkeypatch.setenv("COMPASS_VIEWER_URL", "https://compass.example/viewer/")
    rows = [dict(key="TAG-001|bucket/abc|tag:A & B", rule_id="TAG-001", rule_name="Tag check",
                 severity="LOW", resource_id="bucket/abc")]
    for label in ("violation(s)", "resolved finding(s)"):
        _, body = format_notification("iad", "bucket", "run", label, rows, 10, "location")
        link = next(line.split("Open finding: ")[1] for line in body.splitlines() if "Open finding:" in line)
        assert parse_qs(urlsplit(link).fragment)["finding"] == [rows[0]["key"]]


def test_portal_alerts_store_exact_targets_and_remain_idempotent():
    store = MemoryStore("alerts")
    for _ in range(2):
        publish(store, "privileged-access", "event", "Grant changed", "Two profiles", "2026-12-08T12:00:00Z",
                links=[["profile", "id-a"], ["profile", "id-b"]])
    keys = store.list("portal-alerts/")
    assert len(keys) == 1
    assert json.loads(store.get(keys[0]))["links"] == [["profile", "id-a"], ["profile", "id-b"]]


def test_privileged_warning_records_target_and_redacted_field_changes():
    from datetime import datetime, timezone
    from types import SimpleNamespace
    from urllib.parse import urlencode
    from guard.admin import serve
    from guard.alert_hub import publish_access_warning

    store = MemoryStore("alerts")
    at = datetime.now(timezone.utc).isoformat()
    event = {"event_id": "update-123", "event_time": at, "event_name": "UpdateUser",
             "event_type": "com.oraclecloud.identity.updateuser", "action": "PUT", "status": 200,
             "source": "audit-log", "resource_id": "ocid1.user.oc1..sample",
             "details": {"auditEventMapValue": json.dumps({"adminResourceName": "Changed user",
                 "adminValuesRemoved": {"riskLevel": "HIGH", "password": "old-value"},
                 "adminValuesAdded": {"riskLevel": "LOW", "password": "new-value"}})}}
    for _ in range(2):
        publish_access_warning(store, event, "updateuser · 1 affected privileged profile(s)",
                               links=[["profile", "affected-profile"]])
    assert len(store.list("portal-alerts/")) == 1
    svc = SimpleNamespace(store=store, config_store=MemoryStore("config"))
    url = "/admin/api/admin/portal-alerts"
    headers = {"x-admin-user": "tester"}
    status, _, raw = serve(svc, "GET", url, headers)
    assert status == 200
    summary, = json.loads(raw)["alerts"]
    assert summary["resource"]["name"] == "Changed user"
    assert summary["resource"]["id"] == event["resource_id"]
    assert "activity" not in summary
    ref = f"{at[:10]}/{summary['event_id']}"
    status, _, raw = serve(svc, "GET", url + "?" + urlencode({"record": ref}), headers)
    assert status == 200
    saved = json.loads(raw)["activity"]
    assert saved["event_id"] == event["event_id"]
    assert {row["path"]: row for row in saved["audit_diff"]} == {
        "riskLevel": {"path": "riskLevel", "op": "changed", "before": "HIGH", "after": "LOW"},
        "password": {"path": "password", "op": "changed", "values_hidden": True},
    }
    assert "details" not in saved


def test_legacy_warning_matches_event_id_when_two_events_share_the_same_second():
    from types import SimpleNamespace
    from guard.alert_hub import alert_id, legacy_access_warning

    def activity(event_id, resource):
        return {"source": "audit-log", "event_id": event_id, "resource": {"name": resource}}

    class Reader:
        def history(self, part, days, cursor, limit, after, compact, *, bounds):
            assert part == "activity" and bounds == (1796731200000, 1796731200999)
            if not after:
                return {"rows": [activity("first", "Unrelated user")], "after": "next"}
            return {"rows": [activity("second", "Changed user")]}

    svc = SimpleNamespace(v3_reader=Reader())
    alert = {"event_time": "2026-12-08T12:00:00.419Z", "event_id": alert_id("privileged-access", "second")}
    assert legacy_access_warning(svc, alert)["resource"]["name"] == "Changed user"
