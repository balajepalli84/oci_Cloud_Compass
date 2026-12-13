"""Publish paged OCI recommendations through the scheduled inventory principal."""
import json
import time
from datetime import datetime, timezone

import oci
from requests.exceptions import RequestException

from . import advisor

PREFIX = "overview/advisory-inventory"
CHECKPOINT = f"{PREFIX}/progress.json"


def _read(store, key):
    body, etag = store.get_with_etag(key)
    return (json.loads(body) if body else {}), etag


def _save(store, key, value, etag):
    body = json.dumps(value, separators=(",", ":"))
    return store.put_if_match(key, body, etag) if etag else store.put_new(key, body)


def start(svc):
    previous, etag = _read(svc.store, CHECKPOINT)
    started = datetime.now(timezone.utc).isoformat()
    if previous and previous["started"][:10] == started[:10]:
        if previous["index"] < len(previous["rules"]):
            advisor.enqueue(svc, "catalog/" + previous["started"])
        return
    rules = [rule["id"] for rule in advisor.rules(svc.config_store)
             if rule["enabled"] and (rule["source"] in {"OCI Cloud Advisor", "OCI Limits"})]
    state = {"started": started, "rules": rules, "index": 0, "page": 0, "token": None}
    if _save(svc.store, CHECKPOINT, state, etag) and rules:
        advisor.enqueue(svc, "catalog/" + started)


def resume(svc, started):
    deadline = time.monotonic() + min(75, max(1, svc.time_budget - 45))
    state, etag = _read(svc.store, CHECKPOINT)
    while state.get("started") == started and state["index"] < len(state["rules"]):
        rule_id = state["rules"][state["index"]]
        key = f"{PREFIX}/{rule_id}"
        manifest, version = _read(svc.store, key + ".json")
        token = None
        if manifest.get("attempt", "") < started:
            slot = 1 - manifest.get("slot", 1)
            try:
                result = advisor.recommendation_page(svc, advisor.CATALOG[rule_id], state["token"])
            except (oci.exceptions.ServiceError, RequestException, ValueError) as error:
                # Keep the last successful inventory available during service failures.
                latest = {**manifest, "attempt": started, "errors": [
                    f"OCI could not refresh this recommendation ({getattr(error, 'code', type(error).__name__)})."]}
            else:
                page_key = f"{key}/{slot}/{state['page']}.json"
                old_page, page_etag = _read(svc.store, page_key)
                if old_page.get("started", "") > started:
                    return {"status": "superseded"}
                if old_page.get("started") != started:
                    if not _save(svc.store, page_key, {"started": started, **result}, page_etag):
                        advisor.enqueue(svc, "catalog/" + started)
                        return {"status": "continuing"}
                else:
                    result = old_page
                token = result.get("next")
                latest = {"attempt": started, "started": started, "slot": slot,
                          "pages": state["page"] + 1, "errors": []}
            if not token and not _save(svc.store, key + ".json", latest, version):
                advisor.enqueue(svc, "catalog/" + started)
                return {"status": "continuing"}
        if token:
            state.update(page=state["page"] + 1, token=token)
        else:
            state.update(index=state["index"] + 1, page=0, token=None)
        if not _save(svc.store, CHECKPOINT, state, etag):
            return {"status": "superseded"}
        state, etag = _read(svc.store, CHECKPOINT)
        if time.monotonic() >= deadline and state["index"] < len(state["rules"]):
            advisor.enqueue(svc, "catalog/" + started)
            return {"status": "continuing"}
    return {"status": "complete"}


def read(store, rule_id, token):
    key = f"{PREFIX}/{rule_id}"
    manifest = store.get_json(key + ".json") or {}
    errors = manifest.get("errors", [])
    if not manifest.get("pages"):
        return {"items": [], "pending": not errors, "errors": errors}
    started = manifest["started"]
    page = 0
    if token:
        generation, separator, number = token.rpartition("/")
        if not separator or generation != started or not number.isascii() or not number.isdecimal() or len(number) > 8:
            raise ValueError("Inventory changed or the page is invalid. Reopen this recommendation.")
        page = int(number)
    if page >= manifest["pages"]:
        raise ValueError("Invalid advisory page.")
    result = store.get_json(f"{key}/{manifest['slot']}/{page}.json") or {}
    if result.get("started") != started:
        raise ValueError("Inventory changed. Reopen this recommendation.")
    return {"started": started, "items": result["items"], "unavailable": result.get("unavailable", False),
            "errors": errors, "next": f"{started}/{page + 1}" if page + 1 < manifest["pages"] else None}
