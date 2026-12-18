import time
from types import SimpleNamespace
from unittest.mock import Mock

from guard.store import MemoryStore
from guard import audit_recheck
from guard.ruleset import RuleSet


def test_audit_rechecks_scan_finding_using_current_tags(monkeypatch):
    rid = "ocid1.vcn.oc1.iad.example"
    key = "TAG-001|" + rid
    prior = {"summary": {"resource_id": rid, "compartment_id": "comp", "resource_type": "vcn", "region": "iad"},
             "region": "iad", "rtype": "vcn", "rule_id": "TAG-001", "fkey": key,
             "severity": "LOW", "first_seen": 1000000, "message": "Missing owner"}
    svc = Mock(archive=None, store=MemoryStore())
    svc.v3.repos.findings.db.query.return_value = [prior]
    rule = RuleSet({"rules": [{"id": "TAG-001", "name": "Owner required", "severity": "LOW", "resource_type": "vcn",
                              "violation_when": {"attr": "owner", "op": "eq", "value": ""}}]})
    tree = Mock(by_id={"comp": object()})
    tree.resolve_scope.return_value = ({"comp"}, [])
    collector = Mock(deletions={}, vault_deletions={})
    monkeypatch.setitem(audit_recheck.REGISTRY, "vcn", lambda *args, **kw: collector)
    monkeypatch.setattr(audit_recheck, "record_batch", Mock())
    for i, (owner, expected) in enumerate([("Finance", "RESOLVED"), ("", "OPEN"),
                                           ("PENDING_DELETION", "NOT_CHECKED"), ("DELETED", "NOT_FOUND")]):
        if i < 2:
            collector.collect.return_value = ([{"id": rid, "owner": owner, "compartment_id": "comp", "region": "iad"}], [])
        else:
            collector.collect.return_value = ([], [])
            collector.deletions[("comp", rid)] = {"id": rid, "compartment_id": "comp", "lifecycle_state": owner}
        assert audit_recheck.recheck(svc, rule, tree, rid, "iad", f"20261204T21300{i}Z-evt-1", time.time()+30) == 1
        assert svc.v3.scan.call_args.args[2][0]["status"] == expected
        checked = svc.v3.scan.call_args.args[2][0]["checked_at"]
        reads = collector.collect.call_count
        assert audit_recheck.recheck(svc, rule, tree, rid, "iad", f"20261204T21300{i}Z-evt-1", time.time()+30) == 1
        assert collector.collect.call_count == reads and svc.v3.scan.call_args.args[2][0]["checked_at"] == checked


def test_cis_donut_counts_controls_and_missing_shards():
    from guard.viewer import last_cis_outcomes
    from guard.status import LAST_FULL
    run = "20261204T120000Z-test"
    def read(key):
        if key == LAST_FULL:
            return {"run_id": run}
        if key.endswith("/config.json"):
            return {"version": "1.0", "rules": [
                {"id": f"CIS-{n}", "name": "Control", "resource_type": kind, "severity": "MEDIUM",
                 "violation_when": {"attr": "name", "op": "eq", "value": "bad"}}
                for n, kind in [(1,"vcn"), (2,"subnet"), (3,"object_storage_bucket")]]}
        if key.endswith("/manifest.json"):
            return {"plan": [{"region": "iad", "resource_type": t, "shard": i}
                             for t in ("vcn","subnet","object_storage_bucket") for i in (0,1)]}
        if "type=vcn" in key:
            return {"rules":{"CIS-1":{"evaluated": int("shard=0" in key), "non_compliant": 0}}}
        if "type=subnet" in key and "shard=0" in key:
            return {"rules":{"CIS-2":{"evaluated":2,"non_compliant":2}}}
        return None
    assert last_cis_outcomes(SimpleNamespace(get_json=read))["counts"] == {"Met":1,"Not met":1,"Incomplete":1}



def test_resource_recheck_identity_survives_reordering_and_duplicate_delivery():
    from guard.events import audit_finding_run
    a = {"event_id":"a", "event_time":"2026-12-08T12:00:00Z"}
    b = {"event_id":"b", "event_time":"2026-12-08T12:01:00Z"}
    run = audit_finding_run("iad", "bucket", [a,b])
    assert run.startswith("20261208T120100Z-evt-")
    assert run == audit_finding_run("iad", "bucket", [b,a,a])
    assert run != audit_finding_run("iad", "bucket", [a])


def test_legacy_status_uses_observation_time_even_if_scan_started_first():
    from guard.current_findings import summarize
    history = {"key":"R|i", "firstSeen":"2026-12-08T10:00:00Z", "metadata":{}, "points":{
        "20261208T100000Z-scan":["2026-12-08T10:05:00Z","OPEN","scan",None],
        "20261208T100400Z-evt":["2026-12-08T10:04:00Z","RESOLVED","audit",None]}}
    item = summarize(history, 30)
    assert (item["status"],item["lastSeen"]) == ("OPEN","2026-12-08T10:05:00Z")
    assert [s["status"] for s in item["segments"]] == ["RESOLVED","OPEN"]
