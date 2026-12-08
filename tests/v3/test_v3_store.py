"""Repository tests against a local Oracle NoSQL store (see conftest.py)."""
from guard.db import findings as F, keys
from guard.db.resources import resource_row

T1, T2 = "t0000001", "t0000002"
ROOT, PROD, APP = "ocid1.tenancy.oc1..root", "ocid1.compartment.oc1..prod", "ocid1.compartment.oc1..app"
NOW = keys.to_ms("2026-12-04T12:00:00Z")


def bucket(i, compartment=APP):
    return {"id": f"ocid1.bucket.oc1.iad.b{i:04d}", "name": f"bucket-{i}", "region": "us-ashburn-1",
            "compartment_id": compartment, "compartment_path": "/prod/app", "public_access_type": "NoPublicAccess"}


def finding(resource, rule="CIS-5.1.1", severity="CRITICAL", status="NEW", check=None):
    return {"key": keys.finding_key(rule, resource["id"], check), "rule_id": rule, "rule_name": "Bucket is public",
            "severity": severity, "resource_type": "object_storage_bucket", "resource_id": resource["id"],
            "resource_name": resource["name"], "region": resource["region"], "check": check,
            "compartment_id": resource["compartment_id"], "compartment_path": resource["compartment_path"],
            "message": f"{resource['name']} is public", "status": status, "run_id": "20261204T120000Z-aaaaaaaaaaaa",
            "first_seen": "2026-12-04T12:00:00+00:00"}


def record(repos, tid, resource, f, at=NOW, cis=None, ancestors=(APP, PROD, ROOT)):
    res = resource_row(tid, resource, rtype="object_storage_bucket", service="objectstorage", now_ms=at,
                       ancestors=ancestors)
    row = F.finding_row(tid, f, now_ms=at, service="objectstorage", ancestors=ancestors,
                        cis=cis or {"control": "5.1.1", "level": 1})
    assert repos.findings.record(res, row, F.check_row(row, at_ms=at, run_id=f["run_id"]))
    return row


def test_finding_round_trip_and_tenant_isolation(repos):
    b = bucket(1)
    row = record(repos, T1, b, finding(b))
    got = repos.findings.get(T1, row["fkey"])
    assert got["status"] == "OPEN" and got["cis_control"] == "5.1.1" and got["summary"]["rule_name"]
    assert repos.findings.get(T2, row["fkey"]) is None
    assert repos.resources.get(T1, b["id"])["config"]["public_access_type"] == "NoPublicAccess"
    assert repos.resources.get(T2, b["id"]) is None


def test_findings_list_by_index_with_paging(repos):
    for i in range(10, 22):
        b = bucket(i, PROD if i % 2 else APP)
        record(repos, T1, b, finding(b, severity="HIGH" if i % 3 else "LOW"))
    seen, cursor = [], None
    while True:
        rows, cursor = repos.findings.list(T1, rule="CIS-5.1.1", cursor=cursor, limit=5)
        seen += [r["fkey"] for r in rows]
        if not cursor:
            break
    assert len(seen) == len(set(seen)) >= 12
    worst, _ = repos.findings.list(T1, limit=50)
    ranks = [(r["sev_rank"], r["last_seen"]) for r in worst]
    assert ranks == sorted(ranks, reverse=True)


def test_compartment_exact_and_subtree(repos):
    exact, _ = repos.findings.list(T1, compartment=PROD, limit=200)
    assert exact and all(r["cmp_key"] == keys.short(PROD) for r in exact)
    subtree, _ = repos.findings.list(T1, facets=[keys.facet("c", keys.short(PROD))], limit=200)
    assert len(subtree) > len(exact)                    # includes the child compartment /prod/app
    low, _ = repos.findings.list(T1, facets=[keys.facet("c", keys.short(PROD))], severity="low", limit=200)
    assert low and all(r["severity"] == "LOW" for r in low)


def test_resolution_and_check_timeline(repos):
    b = bucket(50)
    record(repos, T1, b, finding(b), at=NOW)
    record(repos, T1, b, {**finding(b), "run_id": "20261204T150000Z-bbbbbbbbbbbb"}, at=NOW + 3 * 3600_000)
    resolved = record(repos, T1, b, {**finding(b, status="RESOLVED"), "run_id": "20261204T180000Z-cccccccccccc"},
                      at=NOW + 6 * 3600_000)
    checks = repos.findings.checks(T1, resolved["fkey"])
    assert [c["status"] for c in checks] == ["RESOLVED", "OPEN", "OPEN"]
    assert repos.findings.get(T1, resolved["fkey"])["resolved_at"] == NOW + 6 * 3600_000
    older = repos.findings.checks(T1, resolved["fkey"], before_ms=checks[0]["at"])
    assert len(older) == 2


def test_activity_is_idempotent_and_newest_first(repos):
    for i in range(6):
        rec = {"event_id": f"evt-{i}", "event_time": f"2026-12-04T10:0{i}:00Z", "category": "Storage",
               "operation": "updatebucket", "actor": {"principal_id": "ocid1.user.oc1..alice"},
               "resource": {"id": bucket(1)["id"], "compartment_id": APP}, "region": "us-ashburn-1"}
        assert repos.activity.add(T1, rec, service="objectstorage", ancestors=(APP, PROD, ROOT))
    assert not repos.activity.add(T1, rec, service="objectstorage")          # the same event again
    no_ocid = {"event_id": "login-1", "event_time": "2026-12-04T11:00:00Z", "category": "Sign-in",
               "operation": "login", "actor": {"principal_name": "Bob"}, "resource": {"compartment_id": ROOT}}
    assert repos.activity.add(T1, no_ocid, service="identity")
    rows, _ = repos.activity.list(T1, limit=10)
    times = [r["event_time"] for r in rows]
    assert times == sorted(times, reverse=True) and rows[0]["operation"] == "login"
    by_actor, _ = repos.activity.list(T1, by="actor", value="ocid1.user.oc1..alice", limit=10)
    assert len(by_actor) == 6
    by_service, _ = repos.activity.list(T1, by="service", value="identity", limit=10)
    assert [r["operation"] for r in by_service] == ["login"]
    window, _ = repos.activity.list(T1, since_ms=keys.to_ms("2026-12-04T10:02:00Z"),
                                    until_ms=keys.to_ms("2026-12-04T10:04:00Z"))
    assert len(window) == 3
    assert repos.activity.list(T2, limit=10)[0] == []


def test_resource_children_and_changes(repos):
    b = bucket(1)
    res = resource_row(T1, {**b, "public_access_type": "ObjectRead"}, rtype="object_storage_bucket",
                       service="objectstorage", now_ms=NOW + 1000)
    from guard.db.changes import change_row
    change = change_row(res, op="changed", paths=["public_access_type"],
                        diff=[{"path": "public_access_type", "old": "NoPublicAccess", "new": "ObjectRead"}],
                        run_id=None, changed_ms=NOW + 1000)
    assert repos.changes.record(res, change)
    assert repos.changes.record(res, change)                                 # retry: change kept once
    assert len(repos.resources.children(T1, b["id"], "change")) == 1
    assert repos.resources.children(T1, b["id"], "event")[0]["eid"]          # events from the earlier test
    by_type, _ = repos.changes.list(T1, by="type", value="object_storage_bucket")
    assert by_type[0]["paths"] == ["public_access_type"]


def test_documents_lock_and_keep_revisions(repos):
    assert repos.docs.save(T1, "rules.json", {"rules": []}, etag=None, by="alice")
    assert not repos.docs.save(T1, "rules.json", {"rules": ["x"]}, etag=None)    # already exists
    body, etag = repos.docs.get(T1, "rules.json")
    assert repos.docs.save(T1, "rules.json", {"rules": ["CIS-1.7"]}, etag=etag, by="bob")
    assert not repos.docs.save(T1, "rules.json", {"rules": ["stale"]}, etag=etag)  # someone saved first
    assert repos.docs.get(T1, "rules.json")[0] == {"rules": ["CIS-1.7"]}
    revs = repos.docs.revisions(T1, "rules.json")
    assert [r["saved_by"] for r in revs] == ["bob", "alice"]
    assert repos.docs.revision(T1, "rules.json", revs[1]["rev"]) == {"rules": []}
    assert repos.docs.get(T2, "rules.json") == (None, None)
