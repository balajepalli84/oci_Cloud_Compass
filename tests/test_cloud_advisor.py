from types import SimpleNamespace as Obj
from guard import advisor
from guard.store import MemoryStore


def endpoint(name=None, ids=None):
    return Obj(ssl_configuration=Obj(certificate_name=name, certificate_ids=ids))


def test_reports_only_active_direct_attachments():
    lb = Obj(listeners={"tls": endpoint("legacy"), "managed": endpoint(None, ["managed-id"]),
                        "tcp": Obj(ssl_configuration=None)},
             backend_sets={"mixed": endpoint("alias", ["managed-id"]), "internal": endpoint("local-backend")})
    assert advisor.direct_attachments(lb) == [
        {"kind": "Listener", "name": "tls", "certificate": "legacy"},
        {"kind": "Backend set", "name": "internal", "certificate": "local-backend"}]


def test_publication_and_disabled_rule(monkeypatch):
    from guard import advisory_inventory
    monkeypatch.setattr(advisory_inventory, "start", lambda svc: None)
    jobs = []
    svc = Obj(store=MemoryStore(), config_store=MemoryStore(), time_budget=120,
              ctx=Obj(subscribed_regions=lambda: ["iad", "phx"]),
              continuation=Obj(dispatch=lambda payloads, budget_s: jobs.extend(payloads) or []))
    def page(ctx, region, token):
        return {"items": [{"id": "one", "name": "Example"}] if region=="iad" else [],
                "next": "more" if region=="iad" and not token else None, "errors": []}
    monkeypatch.setattr(advisor, "inspect_page", page)
    advisor.start(svc)
    run = jobs.pop()["advisory_refresh"]
    assert advisor.resume(svc, run)["matches"] == 1
    assert advisor.resume(svc, run)["status"] == "already published"
    assert advisor.save_enabled(svc.config_store, False)
    advisor.start(svc)
    assert jobs == []
    assert advisor.resume(svc, run)["status"] == "superseded or disabled"

def test_catalog_controls_are_independent_and_preserve_old_settings():
    store = MemoryStore()
    assert advisor.save_enabled(store, False)
    assert advisor.save_enabled(store, False, "cis-2.1")
    enabled = {r["id"]: r["enabled"] for r in advisor.rules(store)}
    assert not enabled[advisor.RULE] and enabled["nosql-read-limit"]
    assert all(not advisor.CATALOG[key].get("cis") and not advisor.CATALOG[key].get("configuration_rule") for key in enabled)
    assert all(r["why"] and r["action"] and r["category"] for r in advisor.rules(store))
    for field in ("title", "check", "why", "action"):
        texts = [r[field] for r in advisor.rules(store)]
        assert len(set(texts)) == len(texts)


def test_native_resource_page_scopes_the_query_and_preserves_cursor(monkeypatch):
    from unittest.mock import Mock
    ctx = Mock(tenancy_id="tenant", home_region="home")
    api = ctx.client.return_value
    api.list_resource_actions.return_value = Obj(headers={"opc-next-page":"next"},
        data=Obj(items=[Obj(id="action", resource_id="resource", name="disk", resource_type="Volume",
                            compartment_name="Root", compartment_id="t", time_updated=None,
                            metadata={}, extended_metadata={"region":"region1","currencyCode":"USD"}, estimated_cost_saving=10)]))
    monkeypatch.setattr(advisor, "_recommendations", lambda *_: {"example":"rec"})
    page = advisor.recommendation_page(Obj(ctx=ctx), {"id":"oci-example"}, "previous")
    assert page["next"] == "next" and page["items"][0]["id"] == "resource"
    assert page["items"][0]["region"] == "region1"
    assert page["items"][0]["facts"]["Estimated monthly savings"] == "USD 10.00"
    api.list_resource_actions.assert_called_once_with("tenant",True,recommendation_id="rec",
        status="PENDING",lifecycle_state="ACTIVE",limit=50,page="previous")


def test_inventory_pages_publish_together_and_keep_last_success_on_failure(monkeypatch):
    from guard import advisory_inventory as inventory
    import pytest
    store = MemoryStore()
    jobs = []
    svc = Obj(store=store, config_store=MemoryStore(), time_budget=120,
              continuation=Obj(dispatch=lambda payloads, budget_s: jobs.extend(payloads) or []))
    rule = "nosql-read-limit"
    monkeypatch.setattr(advisor, "rules", lambda store: [{**advisor.CATALOG[rule], "enabled":True}])
    monkeypatch.setattr(advisor, "recommendation_page", lambda svc, rule, token:
                        {"items":[{"id":token or "first"}],"next":None if token else "second"})
    assert inventory.read(store, rule, None)["pending"]
    inventory.start(svc)
    assert advisor.resume(svc, jobs.pop()["advisory_refresh"])["status"] == "complete"
    first = inventory.read(store, rule, None)
    assert first["items"][0]["id"] == "first"
    assert inventory.read(store, rule, first["next"])["items"][0]["id"] == "second"
    with pytest.raises(ValueError):
        inventory.read(store, rule, "stale/1")
    inventory.start(svc)
    assert not jobs
    def fail(*args):
        raise ValueError("no availability")
    monkeypatch.setattr(advisor, "recommendation_page", fail)
    store.put_json(inventory.CHECKPOINT, {"started":"9999", "rules":[rule], "index":0,"token":None,"page":0})
    assert inventory.resume(svc, "9999")["status"] == "complete"
    old = inventory.read(store, rule, None)
    assert old["errors"] and old["started"] == first["started"] and old["items"] == first["items"]


def test_all_findings_skip_disabled_rules_and_preserve_native_pages(monkeypatch):
    from guard import advisory_view, advisory_inventory
    svc = Obj(store=MemoryStore(), config_store=MemoryStore())
    native = [r for r in advisor.CATALOG if r.startswith("oci-")]
    disabled = native[1]
    assert advisor.save_enabled(svc.config_store, False, disabled)
    def read(store, rule, cursor):
        assert rule != disabled
        return {"items":[{"id":rule,"key":cursor or "a"}], "started":"today",
                "next":"b" if rule == native[0] and not cursor else None}
    monkeypatch.setattr(advisory_inventory, "read", read)
    assert disabled not in advisory_view.page(svc, "certificates", "")["rule_ids"]
    cursor = ""
    rows = []
    while cursor is not None:
        part = advisory_view.page(svc, "native", cursor)
        rows.extend(part["items"])
        cursor = part["next"]
    assert [r["key"] for r in rows if r["rule_id"] == native[0]] == ["a","b"]
    assert len({(r["rule_id"],r["key"]) for r in rows}) == len(rows)


def test_configuration_owns_matching_condition_on_same_resource(monkeypatch):
    from guard import advisory_view, advisory_inventory, viewer
    svc = Obj(store=MemoryStore(), config_store=MemoryStore())
    svc.store.put_json(viewer.OVERVIEW_SNAPSHOT, {"findings":[
        {"rule_id":"NIST-CP-6.1","resource_id":"critical"},
        {"rule_id":"CIS-5.1.3","resource_id":"other"}]})
    def read(store, rule, cursor):
        assert not advisor.CATALOG[rule].get("configuration_rule")
        return {"items":[{"id":"critical"},{"id":"other"}], "errors":["internal detail"]}
    monkeypatch.setattr(advisory_inventory, "read", read)
    assert advisory_view.page(svc, "security", "") == {"items":[]}
    cursor, items = "", []
    while cursor is not None:
        page = advisory_view.page(svc, "native", cursor)
        assert "errors" not in page
        items.extend(page["items"])
        cursor = page["next"]
    replication = next(r for r,v in advisor.CATALOG.items() if v.get("overlap_rule"))
    assert [r["id"] for r in items if r["rule_id"] == replication] == ["other"]
    assert any(r["id"] == "critical" for r in items)


def test_scan_diagnostics_report_errors_and_pending_inventory():
    from guard import advisory_view, viewer
    svc = Obj(store=MemoryStore(), config_store=MemoryStore())
    svc.store.put_json(viewer.CIS_SCAN_SNAPSHOT, {"unassessed":[{"rule_id":"CIS-1.7","reason":"MFA unavailable"}]})
    svc.store.put_json(advisor.SNAPSHOT, {"started":"today", "items":[], "errors":["Region unavailable"]})
    issues = advisory_view.diagnostics(svc)["issues"]
    assert any("MFA unavailable" in issue for issue in issues)
    assert any("Region unavailable" in issue for issue in issues)
    assert any("Waiting for the first inventory" in issue for issue in issues)
    assert "errors" not in advisory_view.page(svc, "certificates", "")


def test_suppression_is_persistent_independent_and_idempotent():
    import pytest
    from guard import advisory_view as view
    store = MemoryStore()
    cmd = dict(rule=advisor.RULE, resource="example", state="Suppressed", reason="Approved exception")
    key, _, record, _ = view.review(store, cmd, "reviewer")
    assert view.review(store, cmd, "reviewer")[1:3] == (record,record)
    second = view.review(store, {**cmd,"rule":"nosql-read-limit"}, "reviewer")[0]
    assert store.get_json(view.SUPPRESSIONS)[key]["by"] == "reviewer"
    view.review(store, {**cmd,"state":"Active"}, "reviewer")
    assert list(store.get_json(view.SUPPRESSIONS)) == [second]
    for payload in ([], {**cmd,"rule":"cis-2.1"}, {**cmd,"reason":" "}):
        with pytest.raises(ValueError):
            view.review(store, payload, "reviewer")


def test_access_links_use_exact_resource_grant_and_actor_ids(monkeypatch):
    from guard import advisory_view
    import pytest
    store = MemoryStore()
    svc = Obj(store=store,ctx=Obj(tenancy_id="test-related"))
    user, group, target = "ocid1.user.oc1..one", "ocid1.group.oc1..g", "ocid1.bucket.oc1..b"
    monkeypatch.setattr(advisory_view.privileged_access,"profiles",lambda _: {user:{
        "id":user,"name":"Operator","kind":"User","grants":[{"group_ocid":group,
            "policy_statements":[f"Allow group G to read buckets in tenancy where target.bucket.id = '{target}'"]}]}})
    monkeypatch.setattr(advisory_view.high_risk_items,"event_items",lambda _: {"audit-h":{
        "id":"audit-h","resource_id":target,"name":"Review","kind":"Audit change","created":"2026-12-12",
        "grants":[{"access":"Recorded access change"}]}})
    matches=advisory_view.related_access(svc,target,[user])["items"]
    assert {(r.get("profile") or r.get("event"),r["reason"]) for r in matches} == {
        (user,"Resource named in the granting policy"),("2026-12/h","Recorded access change"),
        (user,"Recorded Audit actor for this resource")}
    assert advisory_view.related_access(svc,group,[])["items"][0]["reason"]=="Group granting this access"
    assert advisory_view.related_access(svc,target+"x",[])["items"] == []
    with pytest.raises(ValueError):
        advisory_view.related_access(svc,target,["Operator"])
