"""Phase 5: migrating legacy changes, attributions, Activity and resource state into v3."""
import json
import secrets

import pytest

from guard import viewer
from guard.compartments import CompartmentTree
from guard.v3_migrate import Migration
from guard.v3_reader import V3Reader
from guard.v3_sink import V3Sink
from tests.test_changes import (RDP_WORLD, SECURITY_LISTS, SL_ID, WEB, audit_event, change_records,  # noqa: F401
                                fakes, make, scan)

STEPS = ("changes", "activity", "resources")
ACTIVITY = {"kind": "activity", "event_id": "ev-42", "event_time": "2026-12-04T10:00:00+00:00",
            "category": "Network", "operation": "updatesecuritylist",
            "event_name": "com.oraclecloud.virtualNetwork.UpdateSecurityList", "actor": {"principal_name": "alice"},
            "details": {}, "resource": {"id": SL_ID, "compartment_id": WEB}, "compartment_path": "/prod/web"}


@pytest.fixture
def sink(repos):
    return V3Sink(repos, "t" + secrets.token_hex(4)[:7])


@pytest.fixture
def legacy():
    """Legacy data only (no v3 sink): a baseline, a change found before Audit had it, its late attribution."""
    svc = make()
    scan(svc)
    SECURITY_LISTS[WEB][0]["ingress_rules"].append(RDP_WORLD)
    scan(svc)
    svc.audit.events[WEB] = [audit_event(1)]
    scan(svc)
    for name in ("activity/dt=2026-12-04/ev-42.json", "activity/dt=2026-12-04/ev-42.audit.json"):
        svc.history_store.put(name, json.dumps(ACTIVITY))
    assert any(k.endswith("__attribution.json") for k in change_records(svc))
    return svc


def fold(rows):
    """What the UI shows (ui/src/data.js foldChanges): legacy pages carry attributions as separate rows."""
    changes = {r["change_id"]: dict(r) for r in rows if r.get("kind") == "change"}
    for a in (r for r in rows if r.get("kind") == "attribution"):
        if a["change_id"] in changes:
            changes[a["change_id"]].update({k: a.get(k) for k in ("changed_at", "actor", "time_source", "audit_events")})
    return sorted(changes.values(), key=lambda c: c.get("changed_at") or "", reverse=True)


def migration(svc, sink, **kw):
    return Migration(sink, findings_store=svc.store, history_store=svc.history_store,
                     tree=CompartmentTree.load(None), **kw)


def test_dry_run_counts_and_writes_nothing(legacy, sink):
    result = migration(legacy, sink).run(STEPS)
    assert result["changes"]["changed"] == 1 and result["changes"]["attribution"] == 1
    assert result["activity"]["events"] == 1 and result["resources"]["resources"] == 2      # the tenancy and the list
    assert sink.repos.resources.get(sink.tid, SL_ID) is None
    assert sink.repos.activity.list(sink.tid, limit=10)[0] == []


def test_apply_copies_changes_with_their_attribution(legacy, sink):
    saved = []
    progress = {}
    migration(legacy, sink, dry_run=False, progress=progress).run(STEPS, on_progress=lambda: saved.append(dict(progress)))
    (row,) = sink.repos.resources.children(sink.tid, SL_ID, "change")
    assert row["op"] == "CHANGED" and row["time_source"] == "audit"
    assert row["actor"]["principal_name"] == "alice@example.com"
    assert sink.repos.resources.get(sink.tid, SL_ID)["config"]["ingress_rules"][-1] == RDP_WORLD
    assert set(saved[-1]) == set(STEPS)

    legacy_rows = fold(viewer.chunk_payload(legacy, "changes", 0, 0, 50)["rows"])
    legacy.v3_reader = V3Reader(sink.repos, sink.tid)
    assert fold(viewer.chunk_payload(legacy, "changes", 0, 0, 50)["rows"]) == legacy_rows
    assert viewer.chunk_payload(legacy, "activity", None, 0, 50)["rows"] == [viewer._compact_activity(ACTIVITY)]


def test_rerun_is_idempotent_and_resume_skips_finished_work(legacy, sink):
    progress = {}
    migration(legacy, sink, dry_run=False, progress=progress).run(STEPS)
    again = migration(legacy, sink, dry_run=False).run(STEPS)                 # from scratch: nothing duplicated
    assert again["activity"]["already_present"] == 1
    assert len(sink.repos.resources.children(sink.tid, SL_ID, "change")) == 1
    assert len(sink.repos.activity.list(sink.tid, limit=10)[0]) == 1
    resumed = migration(legacy, sink, dry_run=False, progress=dict(progress)).run(STEPS)
    assert all(set(counts) == {"seconds"} for counts in resumed.values())   # everything was already done
