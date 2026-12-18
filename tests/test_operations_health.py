from unittest.mock import Mock, patch

from guard.worker import _resource_health


def test_resource_health_requires_positive_evidence():
    error = dict(resource_id="r", compartment_id="c", rule_id="rule")
    first, _ = _resource_health([], [error], set(), set(), {}, "01")
    repeat, _ = _resource_health(first, [error], set(), set(), {}, "02")
    assert repeat[0]["count"] == 2
    for state in ["DELETING", "PENDING_DELETION", None]:
        waiting, _ = _resource_health(repeat, [], set(), {("c", "r")}, {("c", "r"): {"lifecycle_state": state}}, "03")
        assert "closed" not in waiting[0]
    passed, _ = _resource_health(repeat, [], {("rule", "r")}, {("c", "r")}, {}, "04")
    assert passed[0]["resolution"] == "recovered"
    reopened, _ = _resource_health(passed, [error], set(), set(), {}, "05")
    assert reopened[0]["count"] == 1 and "closed" not in reopened[0]
    deleted, _ = _resource_health(reopened, [], set(), set(), {("c", "r"): {"lifecycle_state": "DELETED"}}, "06")
    assert deleted[0]["resolution"] == "deleted"


def test_vault_requires_same_compartment_and_operation():
    error = dict(resource_id="vault", compartment_id="a", operation="list_keys")
    rows, _ = _resource_health([], [error], set(), set(), {}, "01")
    rows, _ = _resource_health(rows, [], set(), set(), {}, "02", {("b", "vault")})
    assert "closed" not in rows[0]
    rows, _ = _resource_health(rows, [], set(), set(), {}, "03", {("a", "vault")})
    assert rows[0]["resolution"] == "recovered"


def test_metric_observation_does_not_retry_work():
    with patch.dict("sys.modules", {"fdk": Mock()}):
        from compass_finops import validator
    event = dict(at="2026-12-15T14:04:00+00:00", count=2, type="Error", code="Timeout")
    check = Mock(side_effect=validator.InvocationErrors([event], None))
    issues, checks = [], {}
    validator.probe("Importer", check, "2026-12-15T14:30:00+00:00", issues, checks)
    check.assert_called_once()
    assert issues[0]["events"] == [event]
    assert not checks["Importer"]["passed"]

def test_prior_user_error_only_leaves_attention_after_complete_inventory():
    issue = dict(compartment_id="tenancy", resource_id="user", operation="list_api_keys",
                 code="NotAuthorizedOrNotFound")
    prior, _ = _resource_health([], [issue], set(), set(), {}, "01")
    assert not prior[0].get("resolution")
    partial, _ = _resource_health(prior, [], set(), set(), {}, "02")
    assert not partial[0].get("resolution")
    missing, _ = _resource_health(partial, [], set(), set(), {}, "03", complete={"tenancy"})
    assert missing[0]["resolution"] == "inaccessible"
    recovered, _ = _resource_health(missing, [], set(), {("tenancy", "user")}, {}, "04")
    assert recovered[0]["resolution"] == "recovered"
