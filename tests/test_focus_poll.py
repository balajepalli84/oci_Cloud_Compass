from datetime import date
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

import pytest


from compass_finops.focus_poll import poll


def page(names, next_key=None):
    return SimpleNamespace(data=SimpleNamespace(objects=[SimpleNamespace(name=k) for k in names],
                                                next_start_with=next_key))


def test_direct_poll_pages_reuses_manifest_and_replays_after_failure():
    today = date(2026, 12, 8)
    first = "FOCUS Reports/2026/12/07/one.csv.gz"
    second = "FOCUS Reports/2026/12/08/two.csv.gz"
    store = Mock()
    store.list_objects.side_effect = lambda ns, bucket, **kw: (
        page([second]) if kw["start"] == second else page([first], second))
    cursor = {}
    loaded = set()
    def save(value):
        cursor.update(value)
    def load(ns, bucket, path):
        assert (ns, bucket) == ("cost-explorer", "tenancy")
        if path == second and not failed[0]:
            failed[0] = True
            raise RuntimeError("NoSQL write failed")
        already = path in loaded
        loaded.add(path)
        return {"alreadyProcessed": already}
    failed = [False]
    with pytest.raises(RuntimeError):
        poll(store, "tenancy", lambda: dict(cursor), save, load, today=today, namespace="cost-explorer")
    assert cursor["recent"] == second
    result = poll(store, "tenancy", lambda: dict(cursor), save, load, today=today, namespace="cost-explorer")
    assert result == {"loaded": 1, "alreadyProcessed": 2}
    assert cursor["floor"] == "FOCUS Reports/2026/12/01/"
    assert loaded == {first, second}


def test_direct_and_staged_reports_use_disjoint_charge_keys(monkeypatch):
    with patch.dict("sys.modules", {"fdk": Mock()}):
        from compass_finops import func
    store, db = MagicMock(), Mock()
    db.get_row.return_value.data.value = None
    monkeypatch.setenv("FINOPS_COMPARTMENT", "compartment")
    monkeypatch.setattr(func, "clients", lambda: (store, db))
    def rollup(stream, path, hourly):
        hourly["2026-12-07"][("00", "resource")] = 12
        return {"2026-12-07": {("resource",): 12}}, "2026-12-07T00:00Z"
    monkeypatch.setattr(func, "rollup", rollup)
    periods = []
    monkeypatch.setattr(func, "write_row", lambda db, row: periods.append(row["period"]))
    path = "FOCUS Reports/2026/12/07/report.csv.gz"
    for prefix in ("", "focus:", "priced:"):
        periods.clear()
        func.load_report("bling", "tenancy", path, prefix)
        assert set(periods) == {prefix + "2026-12-07", prefix + "hour:2026-12-07", prefix + "manifest"}
        assert periods[-1] == prefix + "manifest"
        assert db.get_row.call_args.args[1][0] == "period:" + prefix + "manifest"
