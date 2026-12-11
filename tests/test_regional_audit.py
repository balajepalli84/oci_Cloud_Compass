import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from guard import audit_alerts, runtime
from guard.events import entries_of


def test_regional_relay_keeps_event_ids_and_propagates_home_errors(monkeypatch):
    ctx = Mock(default_region="us-phoenix-1")
    monkeypatch.setattr(runtime.OciContext, "from_env", lambda: ctx)
    monkeypatch.setenv("EVENT_HOME_REGION", "us-ashburn-1")
    monkeypatch.setenv("EVENT_INVOKE_ENDPOINT", "https://home.example")
    monkeypatch.setenv("EVENT_FUNCTION_ID", "home-event")
    records = [{"data": {"eventName": "UpdateBucket"}, "id": "audit-original-id"}]
    assert runtime._relay_audit(records) == {"forwarded": 1}
    invoke = ctx.client.return_value.invoke_function
    args, kwargs = invoke.call_args
    assert args == ("home-event",)
    assert ctx.client.call_args.args[1] == "us-ashburn-1"
    assert kwargs["fn_invoke_type"] == "sync"
    forwarded = json.loads(kwargs["invoke_function_body"])
    assert forwarded["audit_region"] == "us-phoenix-1"
    assert entries_of(forwarded) == records
    invoke.side_effect = RuntimeError("home unavailable")
    with pytest.raises(RuntimeError, match="home unavailable"):
        runtime._relay_audit(records)


def test_coverage_preserves_existing_connectors():
    svc = SimpleNamespace(config_store=Mock())
    svc.config_store.get_json.return_value = {"iad": "obsolete", "phx": "legacy", "sjc": "manual"}
    config = {"id": "home", "regional_ids": {"phx": "terraform"}}
    assert audit_alerts._connectors(svc, config, "iad") == {"iad": "home", "phx": "terraform", "sjc": "manual"}


def test_independent_relay_registration_and_removal():
    svc = SimpleNamespace(config_store=Mock(), relay_registry=Mock(), ctx=Mock(), audit_alert_regions={"iad"})
    svc.ctx.subscribed_regions.return_value = ["iad", "phx", "sjc"]
    svc.config_store.get_json.return_value = {}
    svc.relay_registry.list.return_value = ["connectors/phx/ocid1.serviceconnector.test", "connectors/bad"]
    connectors = audit_alerts._connectors(svc, {"id": "home"}, "iad")
    assert connectors["phx"] == "ocid1.serviceconnector.test"
    assert audit_alerts._regions(svc, "iad", connectors) == ["iad", "phx"]
    svc.relay_registry.list.return_value = []
    assert audit_alerts._connectors(svc, {"id": "home"}, "iad") == {"iad": "home"}


def test_admin_can_extend_the_regional_filter_with_domain_events():
    condition = ("data.eventName='UpdatePolicy' or data.additionalDetails.eventId='admin.app.create.success'"
                 " or data.request.path='*AppClientSecretRegenerator*'")
    assert audit_alerts.event_names(condition) == ["UpdatePolicy"]
    with pytest.raises(audit_alerts.AuditAlertError):
        audit_alerts.event_names(condition + " or data.request.path='*'")
