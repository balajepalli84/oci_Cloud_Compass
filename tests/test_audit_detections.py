import pytest

from guard.audit_detections import describe, record
from guard.store import MemoryStore


@pytest.mark.parametrize("operation,previous,current,details,kind", [
    ("AddUserToGroup", {}, {}, {"groupId":"target"}, "Group"),
    ("UploadApiKey", {}, {}, {"userId":"target"}, "User"),
    ("CreatePolicy", {}, {"statements":["Allow group Ops to manage all-resources in tenancy"]}, {}, None),
    ("UpdatePolicy", {"statements":[]}, {"statements":["Endorse group Ops to read buckets in tenancy B"]}, {}, None),
    ("UpdateLog", {"isEnabled":True}, {"isEnabled":False}, {}, None),
    ("DeleteDetectorRecipe", {}, {}, {}, None),
    ("UpdateBucket", {"publicAccessType":"NoPublicAccess"}, {"publicAccessType":"ObjectRead"}, {}, None),
    ("ScheduleVaultDeletion", {}, {}, {}, None),
    ("UpdateSecurityList", {"ingressSecurityRules":[]}, {"ingressSecurityRules":[
        {"source":"0.0.0.0/0", "protocol":"6", "tcpOptions":{"destinationPortRange":{"min":22,"max":22}}}]}, {}, None),
])
def test_success_failure_and_replay(operation, previous, current, details, kind):
    store = MemoryStore()
    event = dict(source="audit-log", event_type="com.oraclecloud.cloudguard.example",
                 event_id="sample", event_name=operation, event_time="2026-12-07T02:00:00Z",
                 risk_state={"previous":previous, "current":current}, details=details, status=403)
    def identities():
        return {(kind, "target"): {"name":"Target identity"}}
    assert record(store, event, identities) == 0
    event["status"] = 200
    assert record(store, event, identities) == 1
    assert record(store, event, identities) == 0
    assert len(store.list("audit-detections/")) == len(store.list("portal-alerts/")) == 1


def test_compound_credential_reference_for_existing_and_new_detection():
    tenancy, owner = "ocid1.tenancy.oc1..tenancy123", "ocid1.user.oc1..user123"
    fingerprint = "35:36:48:d2:81:3c:ce:52:0f:3c:b7:70:a8:38:c0:11"
    resource = f"{tenancy}/{owner}/{fingerprint}"
    item = describe({"rule":"AD-002", "resource_id":resource})
    assert item["subject"] == {"kind":"User", "id":owner}
    assert item["tenancy_id"] == tenancy and item["credential_fingerprint"] == fingerprint
    store = MemoryStore()
    event = dict(source="audit-log",event_name="UploadApiKey",event_id="sample",
                 event_time="2026-12-07T02:00:00Z",status=200,resource_id=resource,
                 actor={"principal_id":"ocid1.user.oc1..caller123"},details={"privateKey":"discard"})
    assert record(store, event, lambda: {("User",owner):{"name":"Key owner"}}) == 1
    row = store.get_json(store.list("audit-detections/")[0])
    assert row["subject"]["id"] == owner and row["subject"]["name"] == "Key owner"
    assert row["actor"]["principal_id"] != owner
    assert "discard" not in str(row)


@pytest.mark.parametrize("previous,current,expected", [
    ("Enabled", "Suspended", 1), ("Suspended", "Suspended", 0),
    (None, "Suspended", 0), ("Enabled", None, 0), ("Suspended", "Enabled", 0),
])
def test_versioning_requires_confirmed_transition(previous, current, expected):
    store = MemoryStore()
    event = dict(source="audit-log", event_name="UpdateBucket", event_id="update",
                 event_time="2026-12-08T12:00:00Z", risk_state={
                     "previous":{"versioning":previous}, "current":{"versioning":current}})
    assert record(store, dict(event,status=403), lambda: {}) == 0
    assert record(store, dict(event,status=200), lambda: {}) == expected
    assert record(store, dict(event,status=200), lambda: {}) == 0
    if expected:
        row = describe(store.get_json(store.list("audit-detections/")[0]))
        assert row["rule"] == "AD-034" and row["review"] and row["evidence"]


def test_key_requires_success_and_identified_key_and_shares_notification():
    from guard.high_risk_items import capture
    store = MemoryStore()
    event = dict(source="audit-log", event_name="DisableKey", event_id="disable",
                 event_time="2026-12-08T12:00:00Z", resource_id="ocid1.key.oc1.iad.sample",
                 details={"vaultId":"ocid1.vault.oc1.iad.sample"}, status=200)
    assert record(store, dict(event,status=400), lambda: {}) == 0
    assert record(store, dict(event,resource_id=None), lambda: {}) == 0
    assert record(store, event, lambda: {}) == 1
    capture(store,event,{**event,"operation":"disablekey","resource":{"id":event["resource_id"]}})
    assert record(store,event,lambda: {}) == 0
    assert len(store.list("portal-alerts/")) == len(store.list("risk-events/")) == 1
    row = describe(store.get_json(store.list("audit-detections/")[0]))
    assert row["rule"] == "AD-035" and row["review"] and "Vault:" in row["evidence"][1]

def test_audit_history_includes_all_dates_and_resumes():
    from types import SimpleNamespace
    from urllib.parse import urlencode
    import json
    from guard import admin
    store = MemoryStore()
    for n in range(43):
        day = "2026-12-07" if n < 40 else "2026-12-08"
        store.put_json(f"audit-detections/{day}/AD-036/{n}.json", {"rule":"AD-036","event_id":str(n),"event_time":day})
    svc = SimpleNamespace(store=store)
    route = "/admin/api/admin/audit-detections"
    def read(url):
        code, _, raw = admin.serve(svc, "GET", url, {"x-admin-user":"tester"})
        assert code == 200
        return json.loads(raw)
    first = read(route)
    last = read(route+"?"+urlencode({"next":first["next"]}))
    assert len(first["items"]) == 40 and last["next"] is None
    assert {r["event_id"] for r in first["items"]+last["items"]} == {str(i) for i in range(43)}
    assert len(read(route+"?day=2026-12-08")["items"]) == 3

def test_credential_detail_distinguishes_self_upload_and_preserves_grant_path():
    from guard.audit_detections import privilege_subject
    rid = "ocid1.user.oc1..example"
    profile = {"id":rid,"last_checked":"2026-12-08T02:00:00Z","credentials":["private"],
               "grants":[{"access":"Manage policies","source_label":"Group · IAM_Admins",
                          "rule_id":"PA-1.2","policy_name":"TeamAdminPolicies",
                          "policy_statements":["Allow group IAM_Admins to manage policies in tenancy"]}]}
    subject = privilege_subject(profile, "User", rid)
    assert subject["grants"][0]["policy_statements"] == profile["grants"][0]["policy_statements"]
    assert subject["inventory_at"] == profile["last_checked"] and "credentials" not in subject
    old = {"rule":"AD-002","event_name":"UploadApiKey","actor":{"principal_id":rid},"resource_id":rid}
    view = describe(old)
    assert "their own OCI account" in view["reason"] and view["subject"] == {"kind":"User","id":rid}
    assert "their own" not in describe({**old,"actor":{"principal_id":"someone_else"}})["reason"]
