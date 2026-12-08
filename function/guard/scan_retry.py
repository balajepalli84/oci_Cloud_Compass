"""Recover throttled workers from their original scan manifest after dispatch drains."""
import json
import os
import re
import time
import uuid
from datetime import datetime, timezone


LIMIT = 3
PARALLEL = 4
PACE_SECONDS = 5
THROTTLE = re.compile(r"TooManyRequests|ReadThrottlingException|WriteThrottlingException|(?:HTTP|status)[\s'\":=]+429\b", re.I)


def throttled(value):
    return getattr(value, "status", None) == 429 or bool(THROTTLE.search(str(value)))


def has_throttle(result):
    details = [*result.get("errors", []), result.get("changes_error", ""),
               *(result.get("changes") or {}).get("audit_issues", [])]
    details.extend(v for k, v in (result.get("v3") or {}).items() if k.endswith("_error"))
    return bool(result.get("throttled")) or any(throttled(item) or isinstance(item, dict) and item.get("http_status") == 429 for item in details)


def key(job):
    return f"runs/{job['run_id']}/retry429/{job['region']}/{job['resource_type']}/{job['shard']}.json"


def note(store, job):
    store.put_new(key(job), json.dumps({"state": "pending", "attempt": 0}))


def transition(store, name, expected, attempt, state, **fields):
    raw, tag = store.get_with_etag(name)
    record = json.loads(raw or "{}")
    if record.get("state") != expected or record.get("attempt") != attempt:
        return False
    record.update(fields, state=state, attempt=attempt + int(state == "queued"))
    return store.put_if_match(name, json.dumps(record), tag)


def run_attempt(svc, payload, execute):
    number = payload["retry_429"]
    name = key(payload)
    if (svc.store.get_json("status/last-run.json") or {}).get("run_id") != payload["run_id"]:
        return {"status": "superseded"}
    if not transition(svc.store, name, "queued", number, "running"):
        return {"status": "duplicate"}
    try:
        result = execute(svc, payload)
    except Exception as exc:
        state = "pending" if throttled(exc) and number < LIMIT else "failed"
        transition(svc.store, name, "running", number, state, error=str(exc)[:450])
        raise
    state = "succeeded"
    if has_throttle(result):
        state = "pending" if number < LIMIT else "exhausted"
    metrics = {}
    try:
        import resource
        metrics["process_peak_mib"] = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)
    except ImportError:
        pass
    transition(svc.store, name, "running", number, state, finished_at=datetime.now(timezone.utc).isoformat(), **metrics)
    return result


def recovered(store, failure):
    if not failure or not throttled(failure.get("error")) or not all(k in failure for k in ("run_id","region","resource_type","shard")):
        return False
    row = store.get_json(key(failure)) or {}
    return row.get("state") == "succeeded" and row["finished_at"] >= failure.get("at", "")


def recover(svc, event, deadline):
    # A concurrent detached delivery must not create another pool of workers.
    run = event["run_id"]
    lease = f"runs/{run}/retry429-controller.json"
    raw, tag = svc.store.get_with_etag(lease)
    if raw and json.loads(raw)["until"] > time.time():
        return {"phase":"already recovering"}
    token = uuid.uuid4().hex
    record = json.dumps({"token":token, "until":time.time()+max(1,deadline-time.monotonic())+60})
    claimed = svc.store.put_if_match(lease,record,tag) if raw else svc.store.put_new(lease,record)
    if not claimed:
        return {"phase":"already recovering"}
    try:
        result = _recover(svc, event, deadline)
    finally:
        raw, tag = svc.store.get_with_etag(lease)
        if raw and json.loads(raw)["token"] == token:
            svc.store.put_if_match(lease, json.dumps({"token":token,"until":0}), tag)
    if result["phase"] == "continuing":
        svc.continuation._one(event)
    return result


def _recover(svc, event, deadline):
    from .worker import _rebuild_summary_if_last, send_digest
    run = event["run_id"]
    state_key = f"runs/{run}/retry429-status.json"
    state = svc.store.get_json(state_key) or {}
    if state.get("phase") == "finished":
        return state
    # Only replay exact payloads from the immutable plan; never accept job fields from the caller.
    last = svc.store.get_json("status/last-run.json") or {}
    if last.get("run_id") != run or last.get("phase") != "dispatched":
        return {"phase": "superseded or dispatching"}
    manifest = svc.store.get_json(f"runs/{run}/manifest.json")
    jobs = {key(job): job for job in manifest["plan"]}
    prefix = f"runs/{run}/retry429/"
    worker_limit = int(os.environ.get("RETRY_WORKER_SECONDS", "900"))
    wait_until = event.get("not_before", 0)
    rows = None
    while time.monotonic() + 90 < deadline:
        now = time.time()
        if wait_until > now:
            time.sleep(min(55, wait_until - now))
            continue
        if (svc.store.get_json("status/last-run.json") or {}).get("run_id") != run:
            return {"phase": "superseded"}
        if rows is None:
            entries = (svc.store.iter_json_objects(prefix) if hasattr(svc.store,"iter_json_objects") else
                       ((k,svc.store.get_json(k)) for k in svc.store.list(prefix)))
            rows = {k: v for k, v in entries if k in jobs}
        else:
            for k, v in rows.items():
                if v["state"] in ("queued", "running"):
                    rows[k] = svc.store.get_json(k)
        active = 0
        pending = []
        for name, row in rows.items():
            phase, number = row["state"], row["attempt"]
            if phase in ("queued", "running"):
                if row["expires"] > now:
                    active += 1
                else:
                    transition(svc.store, name, phase, number, "pending" if number < LIMIT else "exhausted")
                    rows[name] = svc.store.get_json(name)
                    active += 1
            elif phase == "pending":
                pending.append((name, number))
        progress = {"phase":"recovering", "jobs":len(rows), "succeeded":sum(v["state"] == "succeeded" for v in rows.values()),
                    "failed":sum(v["state"] in ("failed","exhausted") for v in rows.values())}
        if not active and not pending:
            if _rebuild_summary_if_last(svc, run, last["workers"]):
                config = svc.store.get_json(f"runs/{run}/config.json") or {}
                send_digest(svc, run, int((config.get("settings") or {}).get("max_findings_per_notification", 25)))
            progress["phase"] = "finished"
            svc.store.put_json(state_key, progress)
            return progress
        if state != progress:
            svc.store.put_json(state_key, progress)
            state = progress
        for name, number in pending[:max(0, PARALLEL-active)]:
            if not transition(svc.store, name, "pending", number, "queued", expires=time.time()+worker_limit+120):
                rows[name] = svc.store.get_json(name)
                continue
            # The reservation and its attempt number must be visible before detached delivery.
            payload = dict(jobs[name], retry_429=number+1, defer_finalize=True)
            rows[name] = {"state":"queued", "attempt":number+1}
            try:
                svc.dispatcher._one(payload)
            except Exception:
                # Delivery can succeed even when OCI times out returning its receipt.
                # Leave the reservation intact; the lease bounds an ambiguous delivery.
                import logging
                logging.getLogger(__name__).exception("Retry worker delivery was not confirmed")
            time.sleep(PACE_SECONDS)
        time.sleep(15)
    return {"phase":"continuing"}
