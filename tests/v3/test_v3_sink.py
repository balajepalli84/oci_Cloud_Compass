"""Phase 3: the scanner's dual write into the v3 tables (local Oracle NoSQL, see conftest.py)."""
import secrets

import pytest

from guard.db import keys
from guard.v3_sink import V3Sink, guarded
from tests.test_e2e import INSTANCES, WEB, fakes, make_services, scan  # noqa: F401  (fakes: autouse fixture)

ROOT_TENANCY = "ocid1.tenancy.oc1..root"


@pytest.fixture
def sink(repos):
    return V3Sink(repos, "t" + secrets.token_hex(4)[:7])


def open_keys(sink, status="OPEN"):
    rows, _ = sink.repos.findings.list(sink.tid, status=status, limit=200)
    return {r["fkey"]: r for r in rows}


def test_scans_write_resources_findings_and_their_timeline(sink):
    svc = make_services()
    svc.v3 = sink
    out, results = scan(svc)
    assert all("scan_error" not in r.get("v3", {}) for r in results), results
    found = open_keys(sink)
    assert set(found) == {"NET-001|i-1", "NET-001|i-4", "STO-001|b-1"}
    assert {r["status"] for r in found.values()} == {"OPEN"}
    web1 = sink.repos.resources.get(sink.tid, "i-1")
    assert web1["rtype"] == "compute_instance" and web1["service"] == "compute"
    assert keys.compartment_facets([WEB])[0] in web1["facets"]                         # subtree search facet

    web2 = sink.repos.resources.get(sink.tid, "i-2")                       # compliant, no finding
    scan(svc)                                                              # unchanged and compliant: not rewritten
    assert sink.repos.resources.get(sink.tid, "i-2")["last_seen"] == web2["last_seen"]
    assert sink.repos.resources.get(sink.tid, "i-1")["last_seen"] > web1["last_seen"]   # rewritten with its check
    assert len(sink.repos.findings.checks(sink.tid, "NET-001|i-1")) == 2   # one check per scan

    INSTANCES["us-ashburn-1"][WEB][0]["public_ip"] = False
    scan(svc)
    assert "NET-001|i-1" not in open_keys(sink)
    resolved = open_keys(sink, "RESOLVED")["NET-001|i-1"]
    assert resolved["resolved_at"] and resolved["first_seen"] == found["NET-001|i-1"]["first_seen"]
    assert sink.repos.findings.checks(sink.tid, "NET-001|i-1")[0]["status"] == "RESOLVED"


def test_deletion_state_survives_nosql_projection(sink, monkeypatch):
    svc = make_services()
    svc.v3 = sink
    scan(svc)
    key = "NET-001|i-1"
    first = open_keys(sink)[key]["first_seen"]
    for state, expected in (("PENDING_DELETION", "NOT_CHECKED"), ("DELETED", "NOT_FOUND")):
        monkeypatch.setitem(INSTANCES["us-ashburn-1"][WEB][0], "state", state)
        scan(svc)
        row = open_keys(sink)[key]
        assert row["summary"]["lifecycle"] == state
        assert row["first_seen"] == first
        assert row["state"] == expected and not row["resolved_at"]
        active, _ = sink.repos.findings.list(sink.tid, rule="NET-001", confirmed_open=True)
        assert key not in {item["fkey"] for item in active}
        assert key not in open_keys(sink, "RESOLVED")


def test_scan_check_finding_never_replaces_a_scanned_resource(sink):
    bucket = {"id": "ocid1.bucket.oc1..b", "name": "b", "resource_type": "object_storage_bucket",
              "compartment_id": ROOT_TENANCY, "region": "us-ashburn-1"}
    sink.scan(None, [bucket], [], "run1")
    violation = {"key": "CIS-6.2|ocid1.bucket.oc1..b", "rule_id": "CIS-6.2", "severity": "MEDIUM", "status": "NEW",
                 "resource_id": bucket["id"], "resource_name": "b", "compartment_id": ROOT_TENANCY,
                 "message": "bucket b is in the root compartment", "first_seen": "2026-12-04T00:00:00+00:00"}
    stats = sink.scan(None, [], [violation], "20261204T181401Z-4e45")
    assert stats["findings"] == 1
    assert sink.repos.resources.get(sink.tid, bucket["id"])["rtype"] == "object_storage_bucket"
    row = open_keys(sink)["CIS-6.2|ocid1.bucket.oc1..b"]
    assert row["last_seen"] == keys.to_ms("2026-12-04T18:14:01Z")
    assert row["cis_control"] == "6.2" and row["cis_level"] == 1 and "cis:6.2" in row["facets"]


def test_unconfirmed_findings_stay_open_with_their_reason(sink):
    res = {"id": "ocid1.instance.oc1..x", "name": "x", "resource_type": "compute_instance", "compartment_id": WEB}
    unconfirmed = {"key": "NET-001|ocid1.instance.oc1..x", "rule_id": "NET-001", "severity": "HIGH", "status": "ERROR",
                   "resource_id": res["id"], "resource_type": "compute_instance", "compartment_id": WEB,
                   "first_seen": "2026-12-04T00:00:00+00:00"}
    sink.scan(None, [res], [unconfirmed], "run1")
    row = open_keys(sink)["NET-001|ocid1.instance.oc1..x"]
    assert (row["status"], row["state"]) == ("OPEN", "ERROR")
    exact, _ = sink.repos.findings.list(sink.tid, rule="NET-001", confirmed_open=True)
    assert exact == []


def test_large_configuration_is_replaced_by_a_marker(sink):
    res = {"id": "ocid1.policy.oc1..big", "name": "big", "resource_type": "iam_policy", "compartment_id": WEB,
           "statements": ["Allow group g to read all-resources in tenancy " + "x" * 100] * 3000}
    sink.scan(None, [res], [], "run1")
    assert sink.repos.resources.get(sink.tid, res["id"])["config"]["truncated"] is True


def test_activity_is_recorded_once(sink):
    record = {"event_id": "ev-1", "event_time": "2026-12-04T10:00:00+00:00", "category": "Network",
              "operation": "updatesecuritylist", "event_name": "com.oraclecloud.virtualNetwork.UpdateSecurityList",
              "actor": {"principal_name": "alice", "principal_id": "ocid1.user..a"},
              "resource": {"id": "ocid1.securitylist.oc1..s", "compartment_id": WEB}, "region": "us-ashburn-1"}
    assert sink.activity(None, record) is True
    assert sink.activity(None, record) is False
    rows = sink.repos.resources.children(sink.tid, "ocid1.securitylist.oc1..s", "event")
    assert len(rows) == 1 and rows[0]["service"] == "virtualnetwork"


def test_guarded_reports_instead_of_raising():
    summary = {}
    assert guarded(summary, "scan", lambda: 1 / 0) is None
    assert summary["v3"]["scan_error"].startswith("ZeroDivisionError")


def test_late_scan_does_not_reopen_and_replay_preserves_all_checks(sink, monkeypatch):
    finding = {"key":"NET-001|i-1", "rule_id":"NET-001", "resource_id":"i-1",
               "resource_type":"compute_instance", "severity":"HIGH"}
    def observe(minute, status):
        at = f"2026-12-08T10:{minute:02d}:00Z"
        sink.scan(None, [], [dict(finding, checked_at=at, status=status, message=f"at {minute}")],
                  f"20261208T10{minute:02d}00Z-run")
    observe(1,"OPEN")
    observe(4,"RESOLVED")
    # Force the first optimistic write to race against a later observation.
    original = sink.repos.findings.record_all
    def concurrent(*args, **kwargs):
        monkeypatch.setattr(sink.repos.findings,"record_all",original)
        observe(6,"RESOLVED")
        return original(*args, **kwargs)
    monkeypatch.setattr(sink.repos.findings,"record_all",concurrent)
    observe(3,"OPEN")
    observe(3,"OPEN")
    observe(5,"OPEN")
    row = sink.repos.findings.get(sink.tid,finding["key"])
    assert (row["status"], row["message"], row["last_seen"]) == ("RESOLVED","at 6",keys.to_ms("2026-12-08T10:06:00Z"))
    assert [(s["status"],s["runs"]) for s in row["segments"]] == [("OPEN",2),("RESOLVED",1),("OPEN",1),("RESOLVED",1)]
    assert len(sink.repos.findings.checks(sink.tid,finding["key"])) == 5
