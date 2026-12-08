"""Phase 4: the viewer served from the v3 tables returns what it returns from the legacy store."""
import json
import secrets

import pytest

from guard import viewer
from guard.db import keys
from guard.store import MemoryStore
from guard.v3_reader import V3Reader
from guard.v3_sink import V3Sink
from tests.v3.legacy_stores import LegacyCurrentStore
from tests.test_e2e import INSTANCES, WEB, fakes, make_services, scan  # noqa: F401  (fakes: autouse fixture)

META = ("rule_id", "severity", "resource_id", "resource_name", "resource_type", "region", "compartment_path",
        "compartment_id", "message")


@pytest.fixture(autouse=True)
def ordered_runs(monkeypatch):
    """Scans in one test run within the same second; give them run ids in scan order, as real runs have."""
    from guard import orchestrator
    real, count = orchestrator.new_run_id, iter(range(10, 100))
    monkeypatch.setattr(orchestrator, "new_run_id", lambda: f"{real()[:-4]}{next(count):04d}")


@pytest.fixture
def tid():
    return "t" + secrets.token_hex(4)[:7]


def scanned(repos, tid):
    svc = make_services()
    svc.store = LegacyCurrentStore("findings")
    svc.v3 = V3Sink(repos, tid)
    for public_ip in (True, True, False, True):          # open, still open, resolved, reopened
        INSTANCES["us-ashburn-1"][WEB][0]["public_ip"] = public_ip
        scan(svc)
    return svc


def v3_view(svc, repos, tid):
    reader = V3Reader(repos, tid)
    view = make_services()
    view.config_store = svc.config_store
    view.store = reader.finding_store(svc.store)
    view.v3_reader = reader
    return view


def test_current_findings_match_the_legacy_history(repos, tid):
    svc = scanned(repos, tid)
    view = v3_view(svc, repos, tid)
    assert set(svc.store.states) == {"NET-001|i-1", "NET-001|i-4", "STO-001|b-1"}
    for key in svc.store.states:
        legacy, v3 = svc.store.current_finding(key), view.store.current_finding(key)
        assert v3["status"] == legacy["status"], key
        assert keys.to_ms(v3["firstSeen"]) == keys.to_ms(legacy["firstSeen"])
        assert keys.to_ms(v3["lastSeen"]) == keys.to_ms(legacy["lastSeen"])
        assert {k: v3["metadata"][k] for k in META} == {k: legacy["metadata"].get(k) for k in META}
        assert [(s["status"], s["runs"]) for s in v3["segments"]] == [(s["status"], s["runs"]) for s in legacy["segments"]]
    flapping = view.store.current_finding("NET-001|i-1")["segments"]
    assert [s["status"] for s in flapping] == ["OPEN", "RESOLVED", "OPEN"]


def test_viewer_endpoints_read_v3(repos, tid, monkeypatch):
    svc = scanned(repos, tid)
    view = v3_view(svc, repos, tid)
    get = lambda query, path="/viewer/api/data": json.loads(viewer.serve(view, "GET", f"{path}?{query}")[2])
    assert json.loads(viewer.serve(view, "GET", "/viewer/api/health")[2])["current_findings"] is True

    page = get("part=findings&history=1&current=1&days=7")
    assert {r["key"] for r in page["current"]} == {"NET-001|i-1", "NET-001|i-4", "STO-001|b-1"}
    assert "NET-001" in page["rules"]

    found = get("part=findings&history=1&current=1&search=1&days=7&q=web-4")
    assert [r["key"] for r in found["current"]] == ["NET-001|i-4"]
    one = get("part=findings&history=1&current=1&key=STO-001|b-1")
    assert one["current"][0]["metadata"]["resource_name"] == "oops"

    monkeypatch.setenv("ADMIN_ENABLED", "true")
    checks = get("part=finding-checks&key=NET-001|i-1", path="/admin/api/data")["checks"]
    assert len(checks) == 4 and checks[0]["status"] == "OPEN" and checks[1]["status"] == "RESOLVED"
    assert all(c["source"].startswith("findings/") for c in checks)       # evidence still opens the legacy file


def test_paging_by_day_walks_every_finding(repos, tid):
    svc = scanned(repos, tid)
    store = v3_view(svc, repos, tid).store
    day = store.latest_finding_day("2000-01-01", "2999-01-01")
    seen, page = [], ""
    while True:
        rows, page = store.current_findings_page(day, page, 1)
        seen += [r["key"] for r in rows]
        if not page:
            break
    assert sorted(seen) == sorted(svc.store.states)
    assert len(list(store.iter_current_findings(day, day))) == 3


def test_activity_history_has_the_legacy_row_shape(repos, tid):
    record = {"kind": "activity", "event_id": "ev-9", "event_time": "2026-12-04T10:00:00+00:00",
              "category": "Network", "operation": "updatesecuritylist",
              "event_name": "com.oraclecloud.virtualNetwork.UpdateSecurityList",
              "actor": {"principal_name": "alice"}, "details": {},
              "resource": {"id": "ocid1.securitylist.oc1..s", "compartment_id": WEB}, "compartment_path": "/prod/web"}
    V3Sink(repos, tid).activity(None, record)
    view = make_services()
    view.history_store = MemoryStore("history")
    view.v3_reader = V3Reader(repos, tid)
    page = viewer.chunk_payload(view, "activity", None, 0, 50)
    assert page["rows"] == [viewer._compact_activity(record)]
    assert page["next"] is None and page["total"] == 1
