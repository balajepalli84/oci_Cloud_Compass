from types import SimpleNamespace

import pytest

from guard.db.mysql import compile_select
from guard.db.mysql_rows import Rows
from guard.fleet_master import FleetStore, serve


class Queries:
    def __init__(self):
        self.calls = []

    def query(self, sql, binds):
        name, statement, args = compile_select(sql, binds, "test-source")
        assert "source_id=%s" in statement and "expires_at>UTC_TIMESTAMP" in statement
        assert args[0] == "test-source"
        self.calls.append((name, statement, args))
        if name == "compass_fleet_registry":
            return [{"source": "a", "info": {"start": "2026-12-30"}},
                    {"source": "b", "info": {"end": "2026-12-31"}}]
        assert name == "compass_fleet_daily"
        return [{"cycle": date, "source": source, "complete": {"counts": {"CRITICAL": 2, "HIGH": 3}}}
                for date in ("2026-12-29", "2026-12-30", "2026-12-31") for source in ("a", "b")]


def test_unfiltered_registry_page():
    db = Queries()
    req = SimpleNamespace(statement="SELECT * FROM compass_fleet_registry t", variables={})
    page = Rows(db).query(req, limit=1)
    assert page.headers["opc-next-page"] == "1"
    assert len(page.data.items) == 1
    assert "ORDER BY t.publisher LIMIT 2 OFFSET 0" in db.calls[0][1]
    Rows(db).query(req, limit=1, page="1")
    assert db.calls[1][1].endswith("OFFSET 1")


@pytest.mark.parametrize("days,start", [("7", "2026-12-25"), ("30", "2026-12-02")])
def test_fleet_trend_range(monkeypatch, days, start):
    monkeypatch.setenv("COMPASS_DATABASE", "mysql")
    db = Queries()
    store = FleetStore.__new__(FleetStore)
    store.client, store.prefix, store.compartment = Rows(db), "compass_fleet", "test"
    status, result = serve(store, "fleet-trend", {"days": days, "cycle": "2026-12-31"})
    assert status == 200 and len(result["days"]) == int(days)
    assert len(db.calls) == 2
    assert db.calls[1][2] == ["test-source", start, "2026-12-31"]
    assert [d["reported"] for d in result["days"][:4]] == [1, 2, 1, 0]
    assert result["days"][1]["critical"] == 4 and result["days"][1]["high"] == 6
