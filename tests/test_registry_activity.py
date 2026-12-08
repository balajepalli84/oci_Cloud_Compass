from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from guard.registry_activity import record, stale_push


def test_push_age_and_missing_timestamp():
    now = datetime.now(timezone.utc)
    old = now - timedelta(days=90)
    repo = SimpleNamespace(time_last_pushed=old, time_created=old, image_count=1,
                           id="repo", compartment_id="comp", display_name="my-repo")
    found = stale_push(repo, now)
    assert found.details["days"] == 90
    keys = []
    store = SimpleNamespace(put_new=lambda k, v: keys.append(k))
    for _ in range(2):
        record(store, found, now.isoformat(), "region", "tenant")
    assert keys[0] == keys[1]
    repo.time_last_pushed = old + timedelta(seconds=1)
    assert stale_push(repo, now) is None
    repo.time_last_pushed = None
    assert stale_push(repo, now) is None
    repo.image_count = 0
    assert stale_push(repo, now).details["last_push"] is None


def test_registry_reader_uses_the_regional_workers_primary_store():
    from guard.page_documents import PageDocuments
    base = object()
    pages = PageDocuments(base, None, "namespace", "compass")
    assert pages.select("registry-activity/2026-12-08/") is base
