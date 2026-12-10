import json
from types import SimpleNamespace

from guard import viewer
from guard.store import MemoryStore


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
