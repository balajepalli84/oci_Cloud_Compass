"""Phase 3: configuration changes and their later Audit attribution in the v3 tables."""
import secrets

import pytest

from guard.v3_sink import V3Sink
from tests.test_changes import (RDP_WORLD, SECURITY_LISTS, SL_ID, WEB, audit_event, change_records,  # noqa: F401
                                fakes, make, scan)


@pytest.fixture
def sink(repos):
    return V3Sink(repos, "t" + secrets.token_hex(4)[:7])


def v3_changes(sink):
    return sink.repos.resources.children(sink.tid, SL_ID, "change")


def test_changes_are_written_with_their_actor(sink):
    svc = make()
    svc.v3 = sink
    scan(svc)
    assert v3_changes(sink) == []                         # baselines are not changes
    SECURITY_LISTS[WEB][0]["ingress_rules"].append(RDP_WORLD)
    svc.audit.events[WEB] = [audit_event(7)]
    scan(svc)
    (legacy,) = change_records(svc).values()
    (row,) = v3_changes(sink)
    assert row["cid"] == legacy["change_id"] and row["op"] == "CHANGED" and row["seq"] == 2
    assert row["paths"] == ["ingress_rules[]"] and row["time_source"] == "audit"
    assert row["actor"]["principal_name"] == "alice@example.com"
    assert sink.repos.resources.get(sink.tid, SL_ID)["config"]["ingress_rules"][-1] == RDP_WORLD


def test_late_audit_attribution_updates_the_change(sink):
    svc = make()
    svc.v3 = sink
    scan(svc)
    SECURITY_LISTS[WEB][0]["ingress_rules"].append(RDP_WORLD)
    scan(svc)                                             # Audit has nothing yet: recorded as a scan-time change
    (row,) = v3_changes(sink)
    assert row["actor"] is None and row["time_source"] == "scan"
    svc.audit.events[WEB] = [audit_event(1)]
    scan(svc)                                             # the next scan finds the caller
    (row,) = v3_changes(sink)
    assert row["time_source"] == "audit" and row["actor"]["principal_name"] == "alice@example.com"


def test_deletion_marks_the_resource(sink):
    svc = make()
    svc.v3 = sink
    scan(svc)
    SECURITY_LISTS[WEB].clear()
    scan(svc)
    assert [r["op"] for r in v3_changes(sink)] == ["DELETED"]
    assert sink.repos.resources.get(sink.tid, SL_ID)["deleted_at"]


def test_viewer_change_history_from_v3_matches_legacy(sink):
    from guard import viewer
    from guard.v3_reader import V3Reader
    svc = make()
    svc.v3 = sink
    scan(svc)
    SECURITY_LISTS[WEB][0]["ingress_rules"].append(RDP_WORLD)
    svc.audit.events[WEB] = [audit_event(7)]
    scan(svc)
    legacy = viewer.chunk_payload(svc, "changes", 0, 0, 50)["rows"]
    svc.v3_reader = V3Reader(sink.repos, sink.tid)
    v3 = viewer.chunk_payload(svc, "changes", 0, 0, 50)["rows"]
    assert v3 == legacy and len(v3) == 1
