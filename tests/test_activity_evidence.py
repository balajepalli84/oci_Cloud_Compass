from guard.events import parse_entry, activity_record
from guard.viewer import _compact_activity


def test_activity_evidence_survives_the_viewer_without_copying_request_payload():
    raw = {"type": "com.oraclecloud.compute.launchinstance", "data": {
        "eventName": "LaunchInstance", "eventGroupingId": "group-1", "compartmentName": "Sandbox",
        "identity": {"callerId": "caller-1"}, "response": {"status": 202},
        "request": {"action": "POST", "id": "req-1", "headers": {"Authorization": "private"},
                    "parameters": {"shape": ["VM.Standard.E5.Flex"], "shapeConfig": {"ocpus": 8},
                                   "userData": "private"}}}}
    event = parse_entry(raw)
    _, record = activity_record(event, "Compute", "launchinstance")
    displayed = _compact_activity(record)
    assert displayed["resource_settings"] == {"shape": "VM.Standard.E5.Flex", "ocpus": "8"}
    assert displayed["audit_context"]["status"] == "202"
    assert displayed["audit_context"]["grouping_id"] == "group-1"
    assert "private" not in str(displayed)
