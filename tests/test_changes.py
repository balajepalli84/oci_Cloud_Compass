"""Change recording: diffing, baseline/created/changed/deleted records, audit attribution, alerts, WORM semantics."""
import copy
import json
from datetime import datetime, timedelta, timezone

import pytest

from guard import orchestrator as orch
from guard.changes import ChangeRecorder, EventIndex, diff_docs, digest, glob, parse_ts, strip
from guard.collectors.base import REGISTRY, Collector
from guard.compartments import CompartmentTree
from guard.ruleset import ConfigError, RuleSet, validate
from guard.store import InlineDispatcher, MemoryStore, PrintNotifier
from guard.worker import Services, run_worker
from tests.test_ruleset import ROOT, tree

WEB = "ocid1.compartment.oc1..web"
SL_ID = "ocid1.securitylist.oc1..sl1"
TOPIC = "ocid1.onstopic.oc1..default"
SSH = {"source": "10.0.0.0/8", "protocol": "tcp", "port_min": 22, "port_max": 22}
RDP_WORLD = {"source": "0.0.0.0/0", "protocol": "tcp", "port_min": 3389, "port_max": 3389}


# ---------------------------------------------------------------- pure functions
def test_diff_list_is_unordered_and_reports_added_and_removed():
    a = {"ingress_rules": [SSH, RDP_WORLD], "name": "x"}
    assert diff_docs(a, {"ingress_rules": [RDP_WORLD, SSH], "name": "x"}) == []
    d = diff_docs({"ingress_rules": [SSH]}, {"ingress_rules": [SSH, RDP_WORLD]})
    assert d == [{"path": "ingress_rules[]", "op": "added", "after": RDP_WORLD}]
    d = diff_docs({"ingress_rules": [SSH, RDP_WORLD]}, {"ingress_rules": [SSH]})
    assert d == [{"path": "ingress_rules[]", "op": "removed", "before": RDP_WORLD}]


def test_diff_scalars_and_dict_keys():
    d = diff_docs({"is_public": False, "tags": {"a": "1"}}, {"is_public": True, "tags": {"a": "1", "b": "2"}})
    assert {"path": "is_public", "op": "changed", "before": False, "after": True} in d
    assert {"path": "tags.b", "op": "added", "after": "2"} in d
    assert len(d) == 2


def test_strip_ignores_by_key_and_path_and_digest_is_order_insensitive():
    item = {"id": "x", "oldest_api_key_age_days": 5, "rules": [{"a": 1, "etag": "z"}], "compartment_path": "a/b"}
    out = strip(item, ("*_age_days", "etag", "compartment_path"))
    assert out == {"id": "x", "rules": [{"a": 1}]}
    assert digest({"l": [1, 2]}) == digest({"l": [2, 1]})
    assert glob("ingress_rules[]", "ingress_rules[]") and glob("a[].b", "a[].*") and not glob("x", "y")


def test_tracking_config_validation():
    base = {"version": "1.0", "rules": [{"id": "R", "resource_type": "security_list"}]}
    ok = {**base, "change_tracking": {"resource_types": ["security_list"],
                                      "watch": [{"id": "W", "resource_types": ["security_list"], "operations": ["added"]}]}}
    assert validate(ok, known_types={"security_list"}) == []
    bad = {**base, "change_tracking": {"resource_types": ["nope"],
                                       "watch": [{"id": "W", "resource_types": ["vcn"]}, {"id": "W"}]}}
    errs = validate(bad, known_types={"security_list", "vcn"})
    assert any("unknown resource type 'nope'" in e for e in errs)
    assert any("not in change_tracking.resource_types" in e for e in errs)
    assert any("duplicate watch id" in e for e in errs)
    assert validate({**base, "change_tracking": {"bogus": 1}})            # schema rejects unknown keys


# ---------------------------------------------------------------- end to end
class FakeCtx:
    tenancy_id, default_region, home_region = ROOT, "us-ashburn-1", "us-ashburn-1"

    def subscribed_regions(self):
        return ["us-ashburn-1"]


SECURITY_LISTS: dict = {}
FAIL: set = set()


class FakeSL(Collector):
    resource_type = "security_list"

    def list_in_compartment(self, comp):
        if comp.id in FAIL:
            raise RuntimeError("boom")
        return [self.make(i["id"], i["name"], comp.id, i.get("state", "AVAILABLE"), i.get("created"), None,
                          ingress_rules=copy.deepcopy(i["ingress_rules"]), oldest_api_key_age_days=i.get("age", 1))
                for i in SECURITY_LISTS.get(comp.id, [])]


class FakeAudit:
    def __init__(self):
        self.events, self.calls, self.fail = {}, [], False

    def fetch(self, region, comp, start, end, deadline=None, max_pages=40):
        self.calls.append((region, comp, start, end))
        if self.fail:
            raise RuntimeError("NotAuthorized")
        return list(self.events.get(comp, [])), False


def audit_event(minutes_ago, rid=SL_ID, user="alice@example.com", action="PUT"):
    t = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
    return {"event_id": f"ev-{minutes_ago}", "event_time": t.isoformat(timespec="seconds"),
            "event_type": "com.oraclecloud.virtualnetwork.updatesecuritylist", "event_name": "UpdateSecurityList",
            "resource_id": rid, "resource_name": "sl-web", "action": action, "path": f"/securityLists/{rid}",
            "request_id": "req1", "status": "200",
            "actor": {"principal_name": user, "principal_id": "ocid1.user..a", "auth_type": "natv",
                      "caller_name": None, "ip_address": "203.0.113.9", "user_agent": "Console"}}


RULES = {
    "version": "1.0", "settings": {"notify_on_resolved": True},
    "rules": [{"id": "DUMMY-1", "resource_type": "security_list", "severity": "LOW", "enabled": False}],
    "change_tracking": {
        "resource_types": ["security_list"],
        "watch": [
            {"id": "CHG-001", "name": "New ingress rule", "resource_types": ["security_list"], "severity": "MEDIUM",
             "paths": ["ingress_rules[]"], "operations": ["added"]},
            {"id": "CHG-002", "name": "Ingress opened to the internet", "severity": "CRITICAL",
             "paths": ["ingress_rules[]"], "operations": ["added"],
             "when": {"attr": "source", "op": "in", "value": ["0.0.0.0/0", "::/0"]}},
        ]},
}


@pytest.fixture(autouse=True)
def fakes(monkeypatch):
    monkeypatch.setitem(REGISTRY, "security_list", FakeSL)
    monkeypatch.setattr(CompartmentTree, "load", classmethod(lambda cls, ctx: tree()))
    SECURITY_LISTS.clear()
    FAIL.clear()
    SECURITY_LISTS[WEB] = [{"id": SL_ID, "name": "sl-web", "ingress_rules": [SSH]}]


def make(rules=RULES):
    svc = Services(ctx=FakeCtx(), store=MemoryStore("findings"), config_store=MemoryStore("config"),
                   notifier=PrintNotifier(), default_topic_id=TOPIC, shard_size=2,
                   history_store=MemoryStore("history"), audit=FakeAudit())
    svc.config_store.put("rules.json", json.dumps(rules))
    svc.dispatcher = InlineDispatcher(run_worker, svc)
    return svc


def scan(svc):
    n = len(svc.notifier.sent)
    out = orch.run_orchestrator(svc)
    assert out["status"] == "dispatched", out
    return svc.notifier.sent[n:]


def change_records(svc):
    return {k: json.loads(v) for k, v in sorted(svc.history_store.data.items()) if k.startswith("changes/")}


def change_alerts(sent):
    return [s for s in sent if "configuration change" in s[1]]


def test_attribution_prefers_the_exact_resource_and_requires_a_lifecycle_match():
    update = audit_event(5)
    create = {**audit_event(7), "event_name": "CreateSecurityList", "action": "POST"}
    delete = {**audit_event(3), "event_name": "DeleteSecurityList", "action": "DELETE"}
    broad = audit_event(1, rid="different-resource")
    path = {**audit_event(2), "resource_id": None, "path": f"/securityLists/{SL_ID}suffix"}
    since = parse_ts(create["event_time"])
    index = EventIndex([update, update, path], broad=[broad])
    assert index.match(SL_ID, since, "CREATED") == []
    assert index.match(SL_ID, since, "DELETED") == []
    assert index.match(SL_ID, since, "CHANGED", allow_broad=True) == [update]
    assert index.match("another-resource", since, "CHANGED") == []
    assert index.match("another-resource", since, "CHANGED", allow_broad=True) == [broad]
    index = EventIndex([update, create, delete])
    assert index.match(SL_ID, since, "CREATED") == [create]
    assert index.match(SL_ID, since, "DELETED") == [delete]


def test_first_scan_baselines_without_alerting():
    svc = make()
    assert change_alerts(scan(svc)) == []
    assert change_records(svc) == {}
    base = [k for k in svc.history_store.data if k.startswith("baseline/")]
    assert any("type=security_list" in k and f"comp={WEB}" in k for k in base)   # every type is tracked
    sl = next(k for k in base if "type=security_list" in k)
    rec = json.loads(svc.history_store.data[sl].decode().splitlines()[0])
    assert rec["operation"] == "BASELINE" and rec["config"]["ingress_rules"] == [SSH]
    assert scan(svc) == []                                  # nothing changed, nothing recorded
    assert change_records(svc) == {}


def test_new_port_is_recorded_with_audit_actor_time_and_alerts():
    svc = make()
    scan(svc)
    SECURITY_LISTS[WEB][0]["ingress_rules"].append(RDP_WORLD)
    svc.audit.events[WEB] = [audit_event(7)]
    sent = scan(svc)

    recs = change_records(svc)
    assert len(recs) == 1
    key, rec = next(iter(recs.items()))
    assert key.startswith("changes/type=security_list/res=") and "__" in key and key.split("/")[-1].startswith("0000000002__")
    assert rec["operation"] == "CHANGED" and rec["seq"] == 2
    assert rec["diff"] == [{"path": "ingress_rules[]", "op": "added", "after": RDP_WORLD}]
    assert rec["time_source"] == "audit" and rec["actor"]["principal_name"] == "alice@example.com"
    assert rec["changed_at"] == svc.audit.events[WEB][0]["event_time"]
    assert rec["config"]["ingress_rules"] and rec["prev_change_id"] is not None
    assert {m["watch_id"] for m in rec["watch_matches"]} == {"CHG-001", "CHG-002"} and rec["severity"] == "CRITICAL"

    alerts = change_alerts(sent)
    assert len(alerts) == 1
    topic, title, body = alerts[0]
    assert title.startswith("[CRITICAL]") and "alice@example.com from 203.0.113.9" in body
    assert "3389" in body and "source: audit" in body and "sl-web" in body


def test_scan_time_used_when_no_audit_event_then_attribution_appended_later():
    svc = make()
    scan(svc)
    SECURITY_LISTS[WEB][0]["ingress_rules"].append(RDP_WORLD)
    scan(svc)
    rec = next(iter(change_records(svc).values()))
    assert rec["time_source"] == "scan" and rec["actor"] is None and rec["changed_at"] == rec["detected_at"]

    svc.audit.events[WEB] = [audit_event(3)]                # audit catches up
    scan(svc)
    recs = change_records(svc)
    assert len(recs) == 2
    add = next(v for k, v in recs.items() if k.endswith("__attribution.json"))
    assert add["kind"] == "attribution" and add["change_id"] == rec["change_id"]
    assert add["actor"]["principal_name"] == "alice@example.com" and add["time_source"] == "audit"
    scan(svc)
    assert len(change_records(svc)) == 2                    # resolved pending is not repeated


def test_compute_creation_retries_near_creation_and_links_only_launch(monkeypatch):
    svc = make()
    rid = "ocid1.instance.oc1.iad.instance"
    launch = {**audit_event(65, rid=rid, user="creator@example.com", action="POST"), "event_name": "LaunchInstance"}
    update = {**audit_event(10, rid=rid, user="editor@example.com", action="PUT"), "event_name": "UpdateInstance"}
    created = parse_ts(launch["event_time"])
    calls = []
    late = False

    def fetch(region, comp, start, end, deadline, max_pages):
        calls.append((region, comp, start, end, max_pages))
        if end - start > timedelta(minutes=2):
            return [update], True
        return ([launch] if late else []), False

    monkeypatch.setattr(svc.audit, "fetch", fetch)
    rs = RuleSet.from_dict(RULES)
    rec = ChangeRecorder(svc, rs, tree(), "NOW", "us-ashburn-1", "compute_instance", None)
    original = {"resource": {"id": rid, "compartment_id": WEB}, "operation": "CREATED", "seq": 1,
                "change_id": "launch-record", "actor": None, "time_source": "scan"}
    pending = rec._attribute(WEB, [(original, created)], [], [])
    assert original["actor"] is None and len(pending) == 1
    assert rec.stats["audit_truncated"] == 1
    assert calls[-1][2:5] == (created - timedelta(minutes=1), created + timedelta(minutes=1), rs.tracking.audit_max_pages)

    late = True
    rec = ChangeRecorder(svc, rs, tree(), "NEXT", "us-ashburn-1", "compute_instance", None)
    addenda = []
    assert rec._attribute(WEB, [], pending, addenda) == []
    assert addenda[0]["change_id"] == original["change_id"]
    assert addenda[0]["actor"]["principal_name"] == "creator@example.com"


def test_audit_failure_falls_back_to_scan_time():
    svc = make()
    scan(svc)
    svc.audit.fail = True
    SECURITY_LISTS[WEB][0]["ingress_rules"].append(RDP_WORLD)
    scan(svc)
    rec = next(iter(change_records(svc).values()))
    assert rec["time_source"] == "scan"
    summary = [json.loads(v) for k, v in svc.store.data.items() if k.startswith("summaries/") and "security_list" in k]
    assert any(s.get("changes", {}).get("audit_errors") for s in summary)


def test_created_and_deleted_resources():
    svc = make()
    scan(svc)
    SECURITY_LISTS[WEB].append({"id": "sl2", "name": "sl-new", "ingress_rules": [SSH],
                                "created": datetime.now(timezone.utc).isoformat()})
    scan(svc)
    created = [r for r in change_records(svc).values() if r["operation"] == "CREATED"]
    assert len(created) == 1 and created[0]["resource"]["name"] == "sl-new" and created[0]["seq"] == 1

    SECURITY_LISTS[WEB].pop(0)
    scan(svc)
    deleted = [r for r in change_records(svc).values() if r["operation"] == "DELETED"]
    assert len(deleted) == 1 and deleted[0]["config"] is None
    assert deleted[0]["last_config"]["name"] == "sl-web" and deleted[0]["seq"] == 2


def test_last_resource_in_a_compartment_deleted_is_still_noticed():
    svc = make()
    scan(svc)
    SECURITY_LISTS[WEB].clear()                             # compartment now empty (Search would prune it)
    scan(svc)
    assert [r["operation"] for r in change_records(svc).values()] == ["DELETED"]


def test_pending_change_is_held_until_deletion_is_confirmed():
    svc = make()
    scan(svc)
    for state in ("DELETING", "PENDING_DELETION", "CANCELLING_DELETION", "AVAILABLE"):
        SECURITY_LISTS[WEB][0]["state"] = state
        scan(svc)
        assert not change_records(svc)
    SECURITY_LISTS[WEB][0]["state"] = "DELETED"
    scan(svc)
    assert [r["operation"] for r in change_records(svc).values()] == ["DELETED"]


def test_scan_error_never_records_a_false_delete_or_change():
    svc = make()
    scan(svc)
    FAIL.add(WEB)
    scan(svc)
    assert change_records(svc) == {}
    FAIL.clear()                                            # compartment recovers unchanged
    scan(svc)
    assert change_records(svc) == {}


def test_ignored_attributes_do_not_create_changes():
    svc = make()
    scan(svc)
    SECURITY_LISTS[WEB][0]["age"] = 99                      # *_age_days is ignored by default
    scan(svc)
    assert change_records(svc) == {}
    rules = copy.deepcopy(RULES)
    rules["change_tracking"]["ignore_attributes"] = ["ingress_rules"]
    svc.config_store.put("rules.json", json.dumps(rules))
    SECURITY_LISTS[WEB][0]["ingress_rules"].append(RDP_WORLD)
    scan(svc)
    assert change_records(svc) == {}


def test_records_are_never_overwritten_and_retries_are_idempotent():
    svc = make()
    scan(svc)
    SECURITY_LISTS[WEB][0]["ingress_rules"].append(RDP_WORLD)
    state_before = {k: v for k, v in svc.store.data.items() if k.startswith("config/")}
    scan(svc)
    first = dict(change_records(svc))
    # Simulate a crash after the WORM write but before the state advanced: the retry re-detects the same change.
    svc.store.data.update(state_before)
    scan(svc)
    assert change_records(svc) == first                     # same key, same content, nothing duplicated
    assert not svc.history_store.put_new(next(iter(first)), "tamper")
    assert json.loads(svc.history_store.data[next(iter(first))])["operation"] == "CHANGED"


def test_catch_all_is_gone_changes_are_recorded_but_only_alerts_notify():
    rules = copy.deepcopy(RULES)
    rules["change_tracking"]["watch"] = []
    rules["change_tracking"]["alert_all_changes"] = True      # old documents may still carry it: ignored
    svc = make(rules)
    scan(svc)
    SECURITY_LISTS[WEB][0]["ingress_rules"].append(SSH | {"port_min": 80, "port_max": 80})
    assert change_alerts(scan(svc)) == []
    assert len(change_records(svc)) == 1                      # still recorded


def test_tracking_disabled_without_history_bucket_and_no_audit_calls():
    svc = make()
    svc.history_store = None
    scan(svc)
    assert not [k for k in svc.store.data if k.startswith("config/")]
    assert any("no history bucket" in s[1] for s in svc.notifier.sent)


def test_non_json_values_do_not_cause_phantom_changes(monkeypatch):
    class Odd(FakeSL):
        def list_in_compartment(self, comp):
            out = super().list_in_compartment(comp)
            for r in out:
                r["time_thing"] = datetime(2026, 1, 1, tzinfo=timezone.utc)
                r["pair"] = ("a", "b")
            return out
    monkeypatch.setitem(REGISTRY, "security_list", Odd)
    svc = make()
    scan(svc)
    scan(svc)
    scan(svc)
    assert change_records(svc) == {}


def test_tracking_covers_every_resource_type_by_default_and_keys_are_ocids():
    from guard import collectors  # noqa: F401
    from guard.collectors.base import REGISTRY
    from guard.events import activity_record, ocid_of
    from guard.ruleset import Tracking
    t = Tracking.from_doc({"enabled": True}, ("all",))
    assert set(t.resource_types) == set(REGISTRY)
    ocid = "ocid1.bucket.oc1.iad.aaaa1111"
    ev = {"event_time": "2026-11-16T10:00:00Z", "event_id": "e1", "resource_id": "/n/ns/b/photos", "path": f"/n/ns/b/photos?x={ocid}",
          "compartment_id": "ocid1.compartment.oc1..c", "details": {}}
    assert ocid_of(ev) == ocid
    _, rec = activity_record(ev, "storage", "update")
    assert rec["resource"]["id"] == ocid and rec["resource"]["raw_id"] == "/n/ns/b/photos"
    ev2 = {**ev, "resource_id": "ocid1.instance.oc1.iad.zzzz", "path": ""}
    assert activity_record(ev2, "compute", "update")[1]["resource"]["id"] == "ocid1.instance.oc1.iad.zzzz"


def test_one_rule_run_scans_only_that_rule_and_keeps_the_others_open():
    rules = {"version": "1.0", "rules": [
        {"id": "A-1", "resource_type": "security_list", "severity": "LOW", "violation_when": {"attr": "name", "op": "eq", "value": "sl-web"}},
        {"id": "B-1", "resource_type": "security_list", "severity": "HIGH", "violation_when": {"attr": "name", "op": "eq", "value": "sl-web"}}]}
    svc = make(rules)
    scan(svc)
    state_keys = [k for k in svc.store.data if k.startswith("state/") and "type=security_list" in k]
    before = {f for k in state_keys for f in json.loads(svc.store.data[k]).get("open", {})}
    assert len(before) == 2
    out = orch.run_orchestrator(svc, {"only_rule": "A-1"})
    assert out["status"] == "dispatched"
    after = {f for k in state_keys for f in json.loads(svc.store.data[k]).get("open", {})}
    assert after == before                                   # B-1 was not forgotten
    manifest = json.loads(svc.store.data[f"runs/{out['run_id']}/manifest.json"])
    assert manifest["rules"] == ["A-1"] and manifest["change_tracking"]["enabled"] is False
    assert orch.run_orchestrator(svc, {"only_rule": "NOPE"})["status"] == "error"


def test_scan_now_for_a_change_alert_tracks_only_its_types_and_evaluates_no_rules():
    svc = make(copy.deepcopy(RULES))
    out = orch.run_orchestrator(svc, {"only_watch": "CHG-001"})
    assert out["status"] == "dispatched", out
    manifest = json.loads(svc.store.data[f"runs/{out['run_id']}/manifest.json"])
    assert manifest["rules"] == [] and manifest["change_tracking"]["types"] == ["security_list"]
    assert orch.run_orchestrator(svc, {"only_watch": "NOPE"})["status"] == "error"


def test_notification_subjects_name_the_rule_or_alert():
    from guard import findings as F
    fs = [{"rule_id": "NET-001", "rule_name": "n", "severity": "HIGH", "resource_id": "r", "resource_name": "a"},
          {"rule_id": "NET-002", "rule_name": "n", "severity": "LOW", "resource_id": "r2", "resource_name": "b"}]
    title, _ = F.format_notification("us-ashburn-1", "vcn", "run1", "new finding(s)", fs, 10, "loc")
    assert title.startswith("[HIGH] OCI Config Guard NET-001, NET-002: 2 ")
    assert F.rule_tag([f"R-{i}" for i in range(5)]) == "R-0, R-1, R-2 +2 more"

def test_daily_retry_uses_saved_change_and_original_detection_window(monkeypatch):
    svc = make()
    rs = RuleSet.from_dict(RULES)
    rec = ChangeRecorder(svc, rs, tree(), "NEXT", "us-ashburn-1", "vcn", None)
    detected = rec.detected - timedelta(hours=25)
    since = detected - timedelta(hours=2)
    pending = {"change_id":"tag-check", "seq":3, "rid":"ocid1.vcn.oc1.iad.example",
               "op":"CHANGED", "since":since.isoformat(), "detected_at":detected.isoformat()}
    original = {"operation":"CHANGED","diff":[{"path":"defined_tags.Team.Owner","after":"ops"}]}
    svc.history_store.put_json(rec._record_key(pending["rid"],3,"tag-check"), original)
    def lookup(ctx,row,start,end):
        assert row == original and start == since - rec.margin and end == detected
        return {"actor":{"principal_name":"audit-user"},"changed_at":end.isoformat(),"time_source":"audit","audit_events":[]}
    monkeypatch.setattr("guard.config_audit.lookup",lookup)
    addenda = []
    assert rec._attribute(WEB, [], [pending], addenda) == []
    assert addenda[0]["actor"]["principal_name"] == "audit-user"
