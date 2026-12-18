"""Exercise a release upgrade against populated stores without connecting to OCI."""
import json
from pathlib import Path

import pytest

from guard.deployment_bootstrap import initialize
from guard.nist_rules.upgrade import install
from guard.store import MemoryStore

ROOT = Path(__file__).resolve().parents[1]


def test_upgrade_keeps_customer_configuration_and_repeated_apply_is_idle():
    starter = json.loads((ROOT / "terraform/rules.json").read_text(encoding="utf-8"))
    payload = {"rules": starter, "deployment": {"region": "home", "functions": []}}
    store = MemoryStore("config")
    assert initialize(store, payload)["initialized"]
    assert store.get_json("rules.json") == starter

    # Simulate an older installation with local edits and a missing built-in check.
    existing = store.get_json("rules.json")
    missing = next(rule for rule in existing["rules"] if rule["id"].startswith("NIST-"))
    existing["rules"].remove(missing)
    edited = next(rule for rule in existing["rules"] if rule["id"].startswith("NIST-"))
    edited.update(name="Customer override", enabled=False, severity="LOW")
    existing["settings"]["regions"] = ["us-phoenix-1"]
    existing["custom_checks"] = [{"name": "customer_check", "sha256": "a" * 64}]
    existing["pending_custom_checks"] = [{"name": "review_queue"}]
    store.put_json("rules.json", existing)
    store.put_json("suppressions.json", {"finding": {"reason": "Maintenance"}})
    store.put_json("other.json", {"keep": True})
    before = dict(store.data)
    assert initialize(store, payload)["initialized"]
    current = store.get_json("rules.json")
    assert all(current[k] == v for k, v in existing.items() if k != "rules")
    by_id = {rule["id"]: rule for rule in current["rules"]}
    assert len(by_id) == len(current["rules"])
    assert missing["id"] in by_id and by_id[edited["id"]] == edited
    assert store.get_version("rules.json", "v2") == before["rules.json"]
    assert all(store.get(k) == v for k, v in before.items() if k != "rules.json")
    versions = {key: len(rows) for key, rows in store.versions.items()}
    assert initialize(store, payload)["initialized"]
    assert versions == {key: len(rows) for key, rows in store.versions.items()}


def test_concurrent_customer_save_is_merged_or_upgrade_stops(monkeypatch):
    store = MemoryStore("config")
    store.put_json("rules.json", {"rules": []})
    save = store.put_if_match

    def edit_before_save(name, body, etag):
        store.put_json(name, {"rules": [], "settings": {"regions": ["customer-region"]}})
        monkeypatch.setattr(store, "put_if_match", save)
        return save(name, body, etag)

    monkeypatch.setattr(store, "put_if_match", edit_before_save)
    install(store)
    assert store.get_json("rules.json")["settings"]["regions"] == ["customer-region"]
    store.put_json("rules.json", {"rules": [], "settings": {"regions": ["another-region"]}})
    before = store.get("rules.json")
    monkeypatch.setattr(store, "put_if_match", lambda *args: False)
    with pytest.raises(RuntimeError, match="concurrently"):
        install(store)
    assert store.get("rules.json") == before
