from datetime import UTC, datetime, timedelta
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

import pytest


@pytest.mark.parametrize("recovers", [True, False])
def test_validator_rechecks_failed_layer_and_records_both_outcomes(recovers):
    with patch.dict("sys.modules", {"fdk": Mock()}):
        from compass_finops import validator
    check = Mock(side_effect=[ValueError("invalid cache"), None if recovers else TimeoutError("read timed out")])
    errors = []
    with patch.object(validator.time, "sleep"):
        validator.probe("Rolling cache", check, "2026-12-11T12:30:00+00:00", errors)
    assert check.call_count == 2
    assert errors[0]["recovered"] is recovers
    assert "invalid cache" in errors[0]["first"]
    if not recovers:
        assert "read timed out" in errors[0]["error"]


@pytest.mark.parametrize("window", [7, 14, 30])
def test_preset_serves_last_saved_window_before_reading_billing_rows(window, monkeypatch):
    with patch.dict("sys.modules", {"fdk": Mock()}):
        from compass_finops import func

    now = datetime.now(UTC)
    saved_at = now - timedelta(days=2)
    length = timedelta(days=window - 1)
    saved = {
        "from": (saved_at.date() - length).isoformat(), "to": saved_at.date().isoformat(),
        "result": {"requestedDays": window},
    }
    monkeypatch.setenv("FINOPS_WEB_BUCKET", "dashboard")
    monkeypatch.delenv("FINOPS_PERIOD_PREFIX", raising=False)
    monkeypatch.setattr(func.DASHBOARD_CACHE[window], "read", lambda load: (saved, saved_at))
    revisions = Mock(side_effect=AssertionError("Preset unexpectedly queried the live feed"))
    monkeypatch.setattr(func, "import_revisions", revisions)
    url = urlsplit(f"/dashboard?from={now.date() - length}&to={now.date()}&snapshot=1")
    result = func.dashboard_data(url, "")
    assert (result["snapshotFrom"], result["snapshotTo"]) == (saved["from"], saved["to"])
    assert result["snapshotAsOf"] == saved_at.isoformat()

    query, days = func.parse_filters(url, '{"region":["us-ashburn-1"]}')
    assert func.dashboard_snapshot(query, days) is None


def test_empty_billing_window_preserves_all_previous_presets(monkeypatch):
    with patch.dict("sys.modules", {"fdk": Mock()}):
        from compass_finops import func

    store = Mock()
    monkeypatch.setenv("FINOPS_NAMESPACE", "test")
    monkeypatch.setenv("FINOPS_WEB_BUCKET", "dashboard")
    monkeypatch.setattr(func, "clients", lambda: (store, None))
    monkeypatch.setattr(func, "get_budgets", Mock(return_value={}))
    monkeypatch.setattr(func, "dashboard", Mock(side_effect=[
        {"availableDays": ["2026-12-10"]}, {"availableDays": []},
    ]))
    with pytest.raises(func.RollingCacheUnavailable, match="14-day"):
        func.write_dashboard_presets(datetime.now(UTC), {}, lambda window: {})
    store.put_object.assert_not_called()


@pytest.mark.parametrize("refreshed,should_fail", [({}, True), ({"primary": 2}, False)])
def test_scheduled_build_reports_lookup_failure_after_publishing(refreshed, should_fail, monkeypatch):
    with patch.dict("sys.modules", {"fdk": Mock()}):
        from compass_finops import func

    monkeypatch.setenv("FINOPS_MODE", "CACHE")
    monkeypatch.setenv("FINOPS_CHARGE_STORAGE", "nosql")
    monkeypatch.setenv("FINOPS_BUDGET_TENANCIES", '{"primary":"tenancy"}')
    monkeypatch.delenv("FINOPS_COMPARTMENT_TENANCIES", raising=False)
    monkeypatch.setattr(func, "refresh_compartment_lookup", lambda: ({}, {}))
    monkeypatch.setattr(func, "refresh_child_budgets", lambda: ({}, refreshed))
    save = Mock()
    monkeypatch.setattr(func, "write_dashboard_presets", save)
    monkeypatch.setattr(func, "write_service_anomalies", Mock())
    monkeypatch.setattr(func, "json_reply", lambda ctx, data: data)
    if should_fail:
        with pytest.raises(RuntimeError, match="budgets for primary"):
            func.handler(None)
    else:
        assert func.handler(None)["written"] == [7, 14, 30]
    save.assert_called_once()


def test_instance_cost_includes_only_requested_storage(monkeypatch):
    with patch.dict("sys.modules", {"fdk": Mock()}):
        from compass_finops import func
    day = "2026-10-10"
    vm = "ocid1.instance.oc1.iad.example"
    disk = "ocid1.bootvolume.oc1.iad.disk"
    rows = [("tenant", "root", "region", "USD", "storage", rid, "", amount)
            for rid, amount in [(disk, "0.25"), ("other", "900")]]
    monkeypatch.setattr(func, "import_revisions", lambda *args: {})
    monkeypatch.setattr(func, "get_compartment_paths", lambda: {})
    monkeypatch.setattr(func, "load_dashboard_days", lambda *args: {day: (rows, "")})
    query = f"/?from={day}&to={day}&resourceOcid={vm}&storageOcids="
    result = func.dashboard_data(urlsplit(query + disk), "")
    assert result["total"] == "0.25"
    assert result["charts"]["resource"] == [[disk, "0.25"]]
    with pytest.raises(func.InvalidRequest):
        func.dashboard_data(urlsplit(query + vm), "")
