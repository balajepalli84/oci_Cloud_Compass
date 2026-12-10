import json

from guard.alert_hub import access_diff, flush_access, grant_history_prefix
from guard.store import MemoryStore


def test_grant_history_distinguishes_policy_edits_and_is_idempotent():
    def profile(statements):
        return {"id": "user", "kind": "User", "name": "sample", "grants": [
            {"source": "policy/group", "access": "manage policies", "policy_statements": statements}]}

    old = profile(["keep", "remove"])
    current = profile(["add", "keep"])
    assert not access_diff([old], {"user": profile(["remove", "keep"])}, "PA-1.2", "scan")
    events = access_diff([old], {"user": current}, "PA-1.2", "scan")
    snapshot = {"published": "2026-12-10T16:00:00Z", "notifications": events}
    store = MemoryStore("findings")
    flush_access(store, snapshot)
    flush_access(store, snapshot)
    key, = store.list(grant_history_prefix("user"))
    row = json.loads(store.get(key))
    assert [g["statement"] for g in row["added"]] == ["add"]
    assert [g["statement"] for g in row["removed"]] == ["remove"]
    assert row["at"] == snapshot["published"]
