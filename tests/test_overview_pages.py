import json
from types import SimpleNamespace

from guard import viewer
from guard.store import MemoryStore


def test_chart_snapshot_groups_visible_findings_and_replaces_previous_summary():
    svc = SimpleNamespace(store=MemoryStore("findings"), config_store=MemoryStore("config"),
                          overview_store=MemoryStore("charts"), config_object="rules.json")
    row = {"severity": "HIGH", "region": "iad", "status": "OPEN", "resource_id": "resource",
           "resource_type": "bucket", "compartment_path": "/team", "rule_id": "A"}
    rows = [dict(row, key=key) for key in ("one", "two", "hidden")]
    rows.append(dict(row, key="privileged", rule_id="PA-1.1"))
    svc.config_store.put_json("suppressions.json", {"items": {"hidden": {"state": "SUPPRESSED"}}})
    svc.store.put_json(viewer.OVERVIEW_SNAPSHOT, {"built_at": "v1", "rules": {}, "findings": rows})
    svc.store.put_json(viewer.CIS_SCAN_SNAPSHOT, {"run_id": "cis"})
    viewer.refresh_overview_charts(svc)
    summary = svc.overview_store.get_json(viewer.OVERVIEW_CHARTS)
    assert summary["affected_resources"] == 1
    assert summary["cis_scan"] == {"run_id": "cis"}
    assert [group["count"] for group in summary["groups"]] == [2]
    assert "resource_id" not in summary["groups"][0]
    svc.config_store.put_json("rules.json", {"rules": [{"id": "A", "plugin": "p", "enabled": False}]})
    viewer.refresh_overview_charts(svc)
    assert svc.overview_store.get_json(viewer.OVERVIEW_CHARTS)["groups"] == []


def test_overview_page_cursor_counts_suppressed_rows(monkeypatch):
    svc = SimpleNamespace(store=MemoryStore("findings"))
    rows = [{"key": str(i), "status": "OPEN"} for i in range(2001)]
    svc.store.put_json(viewer.OVERVIEW_SNAPSHOT, {"built_at": "v1", "rules": {}, "findings": rows})
    monkeypatch.setattr(viewer, "rule_info", lambda *_: {})
    monkeypatch.setattr(viewer, "read_manual_states", lambda _: {"1999": {"state": "SUPPRESSED"}})
    url = "/api/data?part=overview&paged=1"
    first = json.loads(viewer.serve(svc, "GET", url)[2])
    assert first["next"] == 2000 and len(first["findings"]) == 1999
    second = json.loads(viewer.serve(svc, "GET", url + "&version=v1&offset=2000")[2])
    assert second["next"] is None and [row["key"] for row in second["findings"]] == ["2000"]
    assert viewer.serve(svc, "GET", url + "&version=old&offset=2000")[0] == 409

def test_viewer_page_embeds_same_settings_as_health(monkeypatch):
    import re
    from types import SimpleNamespace
    svc = SimpleNamespace(store=SimpleNamespace(current_findings_ready=True), v3_reader=True)
    monkeypatch.setenv("ADMIN_ENABLED", "true")
    monkeypatch.setenv("OVERVIEW_DIRECT_JSON", "true")
    monkeypatch.setenv("ADMIN_URL", "</script><unsafe>")
    for path in ("/viewer", "/admin"):
        page = viewer.serve(svc, "GET", path)[2]
        embedded = re.search(r'<script type="application/json" id="compass-capabilities">(.*?)</script>', page)
        health = json.loads(viewer.serve(svc, "GET", path + "/api/health")[2])
        assert embedded and json.loads(embedded[1]) == health
        assert health["overview_direct"] == (path == "/admin")
        assert "</script><unsafe>" not in page


def test_resource_response_sends_only_relevant_rule_definitions(monkeypatch):
    resource = "ocid1.user.oc1..example"
    row = {"key":"A|"+resource,"metadata":{"rule_id":"A"}}
    store = SimpleNamespace(current_findings_ready=True,resource_findings=lambda rid,after:([row],None))
    svc = SimpleNamespace(v3_reader=True,store=store)
    monkeypatch.setattr(viewer,"read_manual_states",lambda *args,**kwargs:{})
    monkeypatch.setattr(viewer,"rule_info",lambda *_:{"A":{"name":"Current"},"B":{"name":"Unrelated"}})
    url="/admin/api/data?part=findings&history=1&current=1&days=all&resource="+resource
    status,_,body=viewer.serve(svc,"GET",url)
    assert status==200 and set(json.loads(body)["rules"])=={"A"}
    store.resource_findings=lambda rid,after:([row],"next")
    assert set(json.loads(viewer.serve(svc,"GET",url)[2])["rules"])=={"A","B"}
