import pytest

from guard.audit_detections import record, describe
from guard.events import parse_entry
from guard.store import MemoryStore


def launch(number, minute, actor="alice", region="us-ashburn-1", **changes):
    event = dict(source="audit-log", status=200, event_id=str(number), event_name="LaunchInstance",
                 event_time=f"2026-12-08T02:{minute:02}:00Z", region=region, compartment_id="comp",
                 actor={"principal_id":actor}, resource_id=f"ocid1.instance.oc1.iad.sample{number}")
    return {**event, **changes}


def rows(store):
    return [describe(store.get_json(k)) for k in store.list("audit-detections/")]


def test_window_scope_order_and_replay():
    store = MemoryStore()
    for n, minute in enumerate([12, 8, 9, 13]):
        assert record(store, launch(n, minute), None) == 0
    assert record(store, launch(0, 12, event_id="retry"), None) == 0
    assert record(store, launch(8, 10, actor="bob"), None) == 0
    assert record(store, launch(8, 10, region="us-phoenix-1"), None) == 0
    assert record(store, launch(8, 10, compartment_id="other"), None) == 0
    assert record(store, launch(9, 11, status=403), None) == 0
    assert record(store, launch(10, 11), None) == 1
    assert record(store, launch(10, 11), None) == 0
    item, = rows(store)
    assert item["rule"] == "AD-040" and item["event_id"] == "3" and len(item["evidence"]) == 5
    assert item["review"] and item["reason"]


def test_too_far_apart():
    store = MemoryStore()
    assert sum(record(store, launch(n, m), None) for n,m in enumerate([0, 1, 2, 3, 11])) == 0


@pytest.mark.parametrize("cfg,expected", [({"ocpus":32},1), ({"memoryInGBs":512},1), ({"gpus":1},1),
                                            ({"ocpus":31,"memoryInGBs":511},0), ({"ocpus":"nan"},0)])
def test_shape_from_audit_request(cfg, expected):
    raw = {"id":"e", "time":"2026-12-08T02:10:00Z", "data":{"eventName":"LaunchInstance",
           "identity":{"principalId":"actor"}, "resourceId":"ocid1.instance.oc1.iad.example",
           "response":{"status":200}, "request":{"parameters":{"shapeConfig":cfg,"metadata":{"user_data":"private"}}}}}
    store = MemoryStore()
    assert record(store, parse_entry(raw), None) == expected
    if expected:
        item, = rows(store)
        assert item["rule"] == "AD-039" and item["evidence"] and "private" not in str(item)


@pytest.mark.parametrize("low,high,rule", [(443,443,"AD-036"),(22,22,"AD-027"),(4444,4444,"AD-038"),
                                          (20000,21023,"AD-038"),(0,65535,"AD-037")])
def test_opening_and_replay(low, high, rule):
    store = MemoryStore()
    row = {"protocol":"6", "source":"::/0", "tcpOptions":{"destinationPortRange":{"min":low,"max":high}}}
    def state(old, new):
        return {"previous":{"securityRules":old},"current":{"securityRules":new}}
    event = dict(launch(0, 0), event_name="UpdateNetworkSecurityGroupSecurityRules")
    for before, after in [([row],[row]), ([row],[]), ([],[dict(row,direction="EGRESS")]),
                          ([],[dict(row,source="10.0.0.0/8")])]:
        assert record(store, dict(event,risk_state=state(before, after)), None) == 0
    event["risk_state"] = state([], [row])
    assert record(store, event, None) == 1 and record(store, event, None) == 0
    item, = rows(store)
    assert item["rule"] == rule and "::/0" in item["evidence"][0] and item["review"]



def test_combined_sources_cover_only_shared_ports():
    from guard.network_exposure import coverage, merged
    from guard.cis_rules.checks.network import world_open_ports
    rules = [{"source": net, "protocol": "6", "tcpOptions": {"destinationPortRange": {"min": low, "max": high}}}
             for net, low, high in [("0.0.0.0/1", 20, 25), ("128.0.0.0/1", 22, 30)]]
    assert merged(coverage(rules)["0.0.0.0/0", "6"]) == [(22, 25)]
    normalized = [dict(source=row["source"], protocol="tcp", port_min=row["tcpOptions"]["destinationPortRange"]["min"],
                       port_max=row["tcpOptions"]["destinationPortRange"]["max"]) for row in rules]
    assert world_open_ports(normalized, 22) == normalized
    assert not world_open_ports(normalized, 21)


def test_region_subscription_success_only():
    store = MemoryStore()
    event = launch(1, 1, event_name="CreateRegionSubscription")
    assert record(store, {**event, "status": 404}, None) == 0
    assert record(store, event, None) == 1
    assert record(store, event, None) == 0
    assert rows(store)[0]["rule"] == "AD-050"


def test_domain_membership_mapping_preserves_audit_status():
    raw = {"id": "event", "type": "com.oraclecloud.identitydomains.audit", "data": {
        "identity": {"principalId": "actor"}, "additionalDetails": {"eventId": "admin.group.add.member.success",
        "adminResourceId": "group", "adminResourceName": "ops", "actorName": "alice"}}}
    event = parse_entry(raw)
    assert event["event_name"] == "AddUserToGroup" and event["domain_success"]
    assert event["status"] is None and event["actor"]["principal_name"] == "alice"
    raw["data"]["response"] = {"status": 403}
    assert not parse_entry(raw).get("domain_success")
