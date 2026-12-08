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
