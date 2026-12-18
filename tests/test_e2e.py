"""End-to-end: orchestrator -> inline workers -> findings, state, notifications (no OCI calls)."""
import json

import pytest

from guard import orchestrator as orch
from guard.collectors.base import REGISTRY, Collector
from guard.compartments import CompartmentTree
from guard.store import InlineDispatcher, MemoryStore, PrintNotifier
from guard.worker import Services, run_worker
from tests.test_ruleset import ROOT, tree

PROD, WEB, DMZ = "ocid1.compartment.oc1..prod", "ocid1.compartment.oc1..web", "ocid1.compartment.oc1..dmz"
TOPIC = "ocid1.onstopic.oc1..abc"


class FakeCtx:
    tenancy_id, default_region, home_region = ROOT, "us-ashburn-1", "us-ashburn-1"

    def subscribed_regions(self):
        return ["us-ashburn-1", "us-phoenix-1"]


INSTANCES = {  # region -> compartment -> instances
    "us-ashburn-1": {WEB: [{"id": "i-1", "name": "web-1", "public_ip": True, "subnet": "app-private"},
                           {"id": "i-2", "name": "web-2", "public_ip": False, "subnet": "app-private"}],
                     DMZ: [{"id": "i-3", "name": "edge-1", "public_ip": True, "subnet": "dmz"}]},
    "us-phoenix-1": {WEB: [{"id": "i-4", "name": "web-4", "public_ip": True, "subnet": "db-private"}]},
}
FAIL = set()


class FakeInstances(Collector):
    resource_type = "compute_instance"
    search_type = None

    def list_in_compartment(self, comp):
        if comp.id in FAIL:
            raise RuntimeError("boom")
        return [self.make(i["id"], i["name"], comp.id, i.get("state", "RUNNING"), None, None, has_public_ip=i["public_ip"],
                          vnics=[{"public_ip": "1.1.1.1" if i["public_ip"] else None, "subnet_name": i["subnet"]}])
                for i in INSTANCES.get(self.region, {}).get(comp.id, [])]


class FakeBuckets(Collector):
    resource_type = "object_storage_bucket"

    def list_in_compartment(self, comp):
        return [self.make("b-1", "oops", comp.id, "ACTIVE", None, None, is_public=False)] if comp.id == PROD else []


RULES = {"version": "1.0", "settings": {"notify_on_resolved": True, "notification_topics": {"sec": TOPIC}},
         "rules": [
    {"id": "NET-001", "resource_type": "compute_instance", "severity": "HIGH", "name": "No public IP in private subnets",
     "scope": {"include_compartments": ["prod"], "exclude_compartments": ["prod/dmz"]},
     "violation_when": {"attr": "vnics", "op": "any_match", "where": {"all": [
         {"attr": "public_ip", "op": "exists"}, {"attr": "subnet_name", "op": "in", "value": ["app-private", "db-private"]}]}},
     "notify": {"topic": "sec"}},
    {"id": "STO-001", "resource_type": "object_storage_bucket", "severity": "HIGH", "name": "No buckets in prod",
     "scope": {"include_compartments": ["prod"], "regions": ["us-ashburn-1"]}},
]}


@pytest.fixture(autouse=True)
def fakes(monkeypatch):
    monkeypatch.setitem(REGISTRY, "compute_instance", FakeInstances)
    monkeypatch.setitem(REGISTRY, "object_storage_bucket", FakeBuckets)
    monkeypatch.setattr(CompartmentTree, "load", classmethod(lambda cls, ctx: tree()))
    FAIL.clear()
    INSTANCES["us-ashburn-1"][WEB][0]["public_ip"] = True


def make_services():
    notifier = PrintNotifier()
    svc = Services(ctx=FakeCtx(), store=MemoryStore("findings"), config_store=MemoryStore("config"),
                   notifier=notifier, default_topic_id="ocid1.onstopic.oc1..default", shard_size=2)
    svc.config_store.put("rules.json", json.dumps(RULES))
    svc.dispatcher = InlineDispatcher(run_worker, svc)
    return svc


def scan(svc):
    svc.dispatcher.results.clear()
    out = orch.run_orchestrator(svc)
    assert out["status"] == "dispatched", out
    return out, svc.dispatcher.results


def findings(svc, run_id):
    rows = []
    for k, v in svc.store.data.items():
        if k.startswith("findings/") and f"run={run_id}" in k:
            rows += [json.loads(l) for l in v.decode().splitlines()]
    return rows


def test_plan_covers_regions_shards_and_region_filters():
    svc = make_services()
    out, results = scan(svc)
    plan = svc.store.get_json(f"runs/{out['run_id']}/manifest.json")["plan"]
    kinds = {(p["region"], p["resource_type"]) for p in plan}
    assert ("us-ashburn-1", "compute_instance") in kinds and ("us-phoenix-1", "compute_instance") in kinds
    assert ("us-ashburn-1", "object_storage_bucket") in kinds and ("us-phoenix-1", "object_storage_bucket") not in kinds


def test_daily_scans_keep_findings_in_full_scope():
    svc = make_services()
    svc.shard_size = 1
    sweep, _ = scan(svc)
    sweep_manifest = svc.store.get_json(f"runs/{sweep['run_id']}/manifest.json")
    assert sweep_manifest["pruning"]["mode"] == "direct scan"
    assert all(not job["prune"] for job in sweep_manifest["plan"])

    for expected in ("OPEN", "ERROR", "OPEN", "RESOLVED"):
        FAIL.clear()
        if expected == "ERROR":
            FAIL.add(WEB)
        if expected == "RESOLVED":
            INSTANCES["us-ashburn-1"][WEB][0]["public_ip"] = False
        run, _ = scan(svc)
        assert next(row for row in findings(svc, run["run_id"]) if row["key"] == "NET-001|i-1")["status"] == expected
        plan = svc.store.get_json(f"runs/{run['run_id']}/manifest.json")["plan"]
        assert all(not job["prune"] and "compartments" not in job for job in plan)


def test_moved_finding_is_only_restored_by_its_owner_after_peer_finishes():
    from guard.worker import _open_findings, shard_of

    store = MemoryStore()
    run = "20261201T150300Z-a"
    prefix = "state/region=us-ashburn-1/type=compute_instance/"
    owner = shard_of(WEB, 2)
    other = 1 - owner
    row = {"rule_id": "NET-001", "compartment_id": WEB, "first_seen": "2026-11-30T12:00:00Z"}
    store.put_json(f"{prefix}shard={other}.json", {"open": {"rule|resource": row}})
    assert _open_findings(store, prefix, run, other, 2, True) == {}
    store.put_json(f"{prefix}shard={other}.json", {"run_id": run, "shards": 2, "open": {}})
    assert _open_findings(store, prefix, run, owner, 2, True) == {"rule|resource": row}


def test_violations_state_and_notifications():
    svc = make_services()
    out, _ = scan(svc)
    rows = findings(svc, out["run_id"])
    keys = {r["key"] for r in rows}
    # web-1 (ashburn) and web-4 (phoenix) violate; web-2 has no public IP; edge-1 is in the excluded dmz; bucket forbidden
    assert keys == {"NET-001|i-1", "NET-001|i-4", "STO-001|b-1"}
    assert all(r["status"] == "NEW" for r in rows)
    sent = svc.notifier.sent
    assert {t for t, _, _ in sent} == {TOPIC, "ocid1.onstopic.oc1..default"}   # per-rule topic routing
    n = len(sent)

    # second scan, nothing changed -> no new notifications, findings stay OPEN
    out2, _ = scan(svc)
    assert len(svc.notifier.sent) == n
    assert {r["status"] for r in findings(svc, out2["run_id"])} == {"OPEN"}
    assert all(r["first_seen"] and r["checked_at"] and r["resource"] for r in findings(svc, out2["run_id"]))

    # remediate web-1 -> RESOLVED notification
    INSTANCES["us-ashburn-1"][WEB][0]["public_ip"] = False
    out3, _ = scan(svc)
    rows3 = findings(svc, out3["run_id"])
    resolved = next(r for r in rows3 if r["key"] == "NET-001|i-1" and r["status"] == "RESOLVED")
    assert resolved["resolution_evidence"]["result"] == "no_matching_violation"
    assert resolved["resolution_evidence"]["configuration"]["vnics"][0]["public_ip"] is None
    assert resolved["checked_at"] == resolved["resolved_at"]
    assert "resolved" in svc.notifier.sent[-1][1]

    INSTANCES["us-ashburn-1"][WEB][0]["public_ip"] = True
    out4, _ = scan(svc)
    reopened = next(r for r in findings(svc, out4["run_id"]) if r["key"] == "NET-001|i-1")
    assert reopened["status"] == "NEW" and reopened["resource"]["vnics"][0]["public_ip"] == "1.1.1.1"


def test_scan_errors_never_cause_false_resolution():
    svc = make_services()
    scan(svc)
    n = len(svc.notifier.sent)
    FAIL.add(WEB)                          # API errors for the web compartment on the next scan
    out, results = scan(svc)
    assert any(r["errors"] for r in results)
    rows = findings(svc, out["run_id"])
    assert not any(r["status"] == "RESOLVED" for r in rows)
    errors = [r for r in rows if r["status"] == "ERROR"]
    assert errors and all(r["scan_evidence"]["result"] == "scan_error" and r["scan_evidence"]["message"] for r in errors)
    assert len(svc.notifier.sent) == n
    FAIL.clear()
    out, _ = scan(svc)                      # recovered: still open, not "new" again
    assert len(svc.notifier.sent) == n


def test_missing_resource_is_not_resolved_and_can_be_seen_again(monkeypatch):
    svc = make_services()
    scan(svc)
    rows = INSTANCES["us-ashburn-1"][WEB]
    monkeypatch.setitem(INSTANCES["us-ashburn-1"], WEB, rows[1:])
    missing, _ = scan(svc)
    observation = next(r for r in findings(svc, missing["run_id"]) if r["key"] == "NET-001|i-1")
    assert observation["status"] == "NOT_FOUND"
    assert observation["scan_evidence"]["result"] == "resource_not_collected"
    def queue(run):
        return [item for name, raw in svc.store.data.items()
                if name.startswith("summaries/") and f"run={run['run_id']}/" in name
                for item in json.loads(raw).get("health", []) if item.get("key") == "NET-001|i-1"]

    assert queue(missing)[0]["resolution"] == "inaccessible"
    monkeypatch.setitem(INSTANCES["us-ashburn-1"], WEB, rows)
    again, _ = scan(svc)
    assert not queue(again)
    restored = next(r for r in findings(svc, again["run_id"]) if r["key"] == "NET-001|i-1")
    assert restored["status"] == "OPEN" and restored["first_seen"] == observation["first_seen"]


def test_lifecycle_cancellation_error_and_confirmed_deletion(monkeypatch):
    from guard.viewer import _finding_observation

    svc = make_services()
    instance = INSTANCES["us-ashburn-1"][WEB][0]

    def observe(state):
        monkeypatch.setitem(instance, "state", state)
        run, _ = scan(svc)
        return next((f for f in findings(svc, run["run_id"]) if f["key"] == "NET-001|i-1"), None)

    first = observe("RUNNING")
    for state in ("PENDING_DELETION", "SCHEDULING_DELETION", "CANCELLING_DELETION", "FAILED_DELETION",
                  "DELETING", "TERMINATING"):
        row = observe(state)
        assert row["status"] == ("ERROR" if state == "FAILED_DELETION" else "NOT_CHECKED")
        assert row["scan_evidence"]["configuration"]["lifecycle_state"] == state
        assert _finding_observation(row, "file")["meta"]["state"] == state
        assert row["first_seen"] == first["first_seen"]
    restored = observe("RUNNING")
    assert restored["status"] == "OPEN" and restored["first_seen"] == first["first_seen"]
    FAIL.add(WEB)
    assert observe("DELETED")["status"] == "ERROR"
    FAIL.clear()
    gone = observe("TERMINATED")
    assert gone["status"] == "NOT_FOUND" and gone["scan_evidence"]["result"] == "resource_deleted"
    assert gone["scan_evidence"]["configuration"]["id"] == "i-1"
    assert observe("TERMINATED")["inaccessible"]["count"] == 1
    assert observe("RUNNING")["first_seen"] == first["first_seen"]


def test_invalid_rules_alert_and_no_scan():
    svc = make_services()
    svc.config_store.put("rules.json", json.dumps({"version": "1.0", "rules": [{"id": "x", "resource_type": "nope"}]}))
    out = orch.run_orchestrator(svc)
    assert out["status"] == "invalid_config" and svc.notifier.sent and "invalid" in svc.notifier.sent[0][1]
    assert not any(k.startswith("runs/") for k in svc.store.data)


def test_compartment_filters_are_ignored_and_never_warn():
    svc = make_services()
    base, _ = scan(svc)
    n = len([r for r in findings(svc, base["run_id"]) if r["rule_id"] == "NET-001"])
    doc = json.loads(svc.config_store.get("rules.json"))
    doc["rules"][0]["scope"] = {"include_compartments": ["typo/path"]}      # an old file: the key is ignored
    svc.config_store.put("rules.json", json.dumps(doc))
    out, _ = scan(svc)
    assert not out["warnings"]
    assert len([r for r in findings(svc, out["run_id"]) if r["rule_id"] == "NET-001"]) == n


def test_one_digest_per_topic_for_the_whole_run():
    from guard import worker as W
    svc = make_services()
    out, results = scan(svc)
    sent = svc.notifier.sent
    jobs = svc.store.get_json(f"runs/{out['run_id']}/manifest.json")["plan"]
    assert len(jobs) > 2 and len(sent) == 2                                    # many jobs, one email per topic
    assert {t for t, _, _ in sent} == {TOPIC, "ocid1.onstopic.oc1..default"}
    net = next(b for t, _, b in sent if "NET-001" in b)
    assert "i-1" in net and "i-4" in net and "us-ashburn-1" in net and "us-phoenix-1" in net   # both regions in one email
    assert svc.store.put_new(f"notify/run={out['run_id']}/_sent", "{}") is False              # marker is claimed
    assert W.send_digest(svc, out["run_id"]) == 0 and len(svc.notifier.sent) == 2             # a second call sends nothing


def test_unfinished_run_is_flushed_by_the_next_run():
    from guard import worker as W
    svc = make_services()
    out, _ = scan(svc)
    run = out["run_id"]
    svc.notifier.sent.clear()
    svc.store.data.pop(f"notify/run={run}/_sent")                               # as if the last worker never finished
    assert W.flush_stale_digests(svc, "other", min_age_s=0) == 2 and len(svc.notifier.sent) == 2
    assert W.flush_stale_digests(svc, "other", min_age_s=0) == 0                # only once
    svc.store.data.pop(f"notify/run={run}/_sent")
    assert W.flush_stale_digests(svc, run, min_age_s=0) == 0                    # never the run in progress


def test_failed_digest_can_be_retried():
    from guard import worker as W
    svc = make_services()
    out, _ = scan(svc)
    run = out["run_id"]
    svc.store.data.pop(f"notify/run={run}/_sent")
    real = svc.notifier.publish
    svc.notifier.publish = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("ons down"))
    with pytest.raises(RuntimeError):
        W.send_digest(svc, run)
    svc.notifier.publish = real
    svc.notifier.sent.clear()
    assert W.send_digest(svc, run) == 2


def test_deleted_or_disabled_rule_does_not_resolve_its_findings():
    import copy
    svc = make_services()
    svc.config_store.put("rules.json", json.dumps(copy.deepcopy(RULES)))
    scan(svc)
    gone = copy.deepcopy(RULES)
    gone["rules"] = [r for r in gone["rules"] if r["id"] != "NET-001"]
    svc.config_store.put("rules.json", json.dumps(gone))
    out, _ = scan(svc)
    assert not [r for r in findings(svc, out["run_id"]) if r["status"] == "RESOLVED"]
    back = copy.deepcopy(RULES)                       # turn it back on: still the same open findings, not new ones
    svc.config_store.put("rules.json", json.dumps(back))
    out, _ = scan(svc)
    rows = [r for r in findings(svc, out["run_id"]) if r["rule_id"] == "NET-001"]
    assert rows and all(r["status"] == "OPEN" for r in rows)
    off = copy.deepcopy(RULES)
    [r.update(enabled=False) for r in off["rules"] if r["id"] == "NET-001"]
    svc.config_store.put("rules.json", json.dumps(off))
    out, _ = scan(svc)
    assert not [r for r in findings(svc, out["run_id"]) if r["status"] == "RESOLVED"]
