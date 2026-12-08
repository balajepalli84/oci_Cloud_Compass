"""Phase 5: migrating the legacy current findings (status periods and scan checks) into v3."""
import secrets

import pytest

from guard.compartments import CompartmentTree
from guard.db import keys
from guard.v3_migrate import Migration
from guard.v3_reader import V3Reader
from guard.v3_sink import V3Sink
from guard.store import MemoryStore
from tests.v3.legacy_stores import LegacyCurrentStore
from tests.v3.test_v3_reader import META, ordered_runs  # noqa: F401  (autouse fixture)
from tests.test_e2e import INSTANCES, WEB, fakes, make_services, scan  # noqa: F401  (fakes: autouse fixture)


@pytest.fixture
def sink(repos):
    return V3Sink(repos, "t" + secrets.token_hex(4)[:7])


@pytest.fixture
def legacy():
    svc = make_services()
    svc.store = LegacyCurrentStore("findings")
    for public_ip in (True, True, False, True):          # open, still open, resolved, reopened
        INSTANCES["us-ashburn-1"][WEB][0]["public_ip"] = public_ip
        scan(svc)
    return svc


def migrate(svc, sink, **kw):
    return Migration(sink, findings_store=svc.store, history_store=MemoryStore("history"),
                     tree=CompartmentTree.load(None), **kw).run(["findings"])


def test_findings_match_the_legacy_summaries(legacy, sink):
    assert migrate(legacy, sink)["findings"]["open"] == 3                   # dry run counts
    assert sink.repos.findings.get(sink.tid, "NET-001|i-1") is None
    migrate(legacy, sink, dry_run=False)
    store = V3Reader(sink.repos, sink.tid).finding_store(legacy.store)
    for key in legacy.store.states:
        old, new = legacy.store.current_finding(key), store.current_finding(key)
        assert new["status"] == old["status"], key
        assert keys.to_ms(new["firstSeen"]) == keys.to_ms(old["firstSeen"])
        assert keys.to_ms(new["lastSeen"]) == keys.to_ms(old["lastSeen"])
        assert {k: new["metadata"][k] for k in META} == {k: old["metadata"].get(k) for k in META}
        assert [(s["status"], s["runs"]) for s in new["segments"]] == [(s["status"], s["runs"]) for s in old["segments"]]
    old, new = legacy.store.current_finding_history("NET-001|i-1"), store.current_finding_history("NET-001|i-1")
    instants = {keys.to_ms(at) for at, *_ in old["points"].values()}        # test scans share seconds
    assert {keys.to_ms(p[0]) for p in new["points"].values()} == instants
    assert max(new["points"].values())[1] == "OPEN"


def test_finding_stubs_never_replace_a_scanned_resource(legacy, sink):
    resource = {"id": "i-1", "name": "scanned-name", "compartment_id": WEB, "resource_type": "compute_instance",
                "region": "us-ashburn-1"}
    sink.scan(CompartmentTree.load(None), [resource], [], "run-1")
    before = sink.repos.resources.get(sink.tid, "i-1")
    migrate(legacy, sink, dry_run=False)
    migrate(legacy, sink, dry_run=False)                                    # and a second run changes nothing
    assert sink.repos.resources.get(sink.tid, "i-1")["name"] == before["name"] == "scanned-name"
    instants = {at for at, *_ in legacy.store.current_finding_history("NET-001|i-1")["points"].values()}
    assert len(sink.repos.findings.checks(sink.tid, "NET-001|i-1", limit=50)) == len(instants)


def test_resume_starts_after_the_last_finished_key(legacy, sink):
    keys_in_order = sorted(legacy.store.states)
    result = migrate(legacy, sink, dry_run=False, progress={"findings": keys_in_order[0]})
    assert sum(v for k, v in result["findings"].items() if k != "seconds") == len(keys_in_order) - 1
    assert sink.repos.findings.get(sink.tid, keys_in_order[0]) is None
