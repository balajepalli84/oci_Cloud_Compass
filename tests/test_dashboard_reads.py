import json
import threading
from types import SimpleNamespace

from guard import admin, advisor, advisory_view, advisory_inventory, high_risk_items, privileged_access


def test_access_overview_reuses_request_thread(monkeypatch):
    monkeypatch.setenv("COMPASS_DATABASE", "mysql")
    calls = []
    def read(store):
        calls.append(threading.get_ident())
        return {"user": {"id": "user"}}
    monkeypatch.setattr(privileged_access, "profiles", read)
    monkeypatch.setattr(high_risk_items, "event_items", lambda svc: {"event": {}})
    monkeypatch.setattr(high_risk_items, "documents", lambda *_: [("key", {"id": "event"})])
    monkeypatch.setattr(high_risk_items, "review_status",
                        lambda item, review, now: "Granted" if review else "Attention Needed")
    svc = SimpleNamespace(store=None, config_store=None)
    code, _, body = admin.serve(svc, "GET", "/admin/api/admin/access-overview", {})
    assert code == 200
    assert json.loads(body) == {"Granted": 1, "Attention Needed": 1, "Rejected requests": 0}
    assert calls == [threading.get_ident()]


def test_advisory_skips_empty_pages_without_dropping_results(monkeypatch):
    monkeypatch.setenv("COMPASS_DATABASE", "mysql")
    catalog = {str(i): {"id": str(i), "enabled": True, "overlap_rule": str(i)} for i in range(17)}
    monkeypatch.setattr(advisor, "CATALOG", catalog)
    monkeypatch.setattr(advisor, "rules", lambda _: list(catalog.values()))
    reads = []
    svc = SimpleNamespace(config_store=None, store=SimpleNamespace(get_json=lambda key: reads.append(key)))
    def read(store, rid, cursor):
        return {"items": [{"id": rid}] if int(rid) >= 10 else [], "unavailable": rid == "2"}
    monkeypatch.setattr(advisory_inventory, "read", read)
    a = advisory_view.page(svc, "native", "")
    assert len(a["items"]) == 5 and a["unavailable"] == ["2"] and len(reads) == 1
    b = advisory_view.page(svc, "native", a["next"])
    assert not b["next"] and len(reads) == 2
    assert [r["id"] for r in a["items"] + b["items"]] == list(catalog)[10:]
