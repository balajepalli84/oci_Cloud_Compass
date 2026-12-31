"""Small status records, and the read-only views the Admin screen builds from them.

The point is to let someone debug without going in blind: where every file is stored, which function does what,
when the scan and the event path last ran, and, for one alert, why it did or did not fire.

Records (all in the findings bucket, under status/, overwritten in place; they are diagnostics, not history):
  status/last-run.json            the last run the orchestrator started (full, one rule or one alert)
  status/last-full-run.json       the last full run
  status/event-function.json      the last batch the event function handled
  status/alerts/<alert id>.json   the last time an alert matched, and whether it was emailed
Writing them never fails the work they describe.
"""
from __future__ import annotations

import logging
import os
import re
import secrets
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

log = logging.getLogger("guard.status")

LAST_RUN, LAST_FULL, EVENT_FN = "status/last-run.json", "status/last-full-run.json", "status/event-function.json"
DEPLOYMENT = "deployment.json"
FN_ROLES = ("orchestrator", "worker", "event")
_SAFE = re.compile(r"[^A-Za-z0-9._-]")


def _store(svc):
    return getattr(svc, "store", None)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _put(store, name: str, obj) -> None:
    if store is None:
        return
    try:
        store.put_json(name, obj)
    except Exception:  # noqa: BLE001 - diagnostics must never break the work
        log.warning("could not write %s", name, exc_info=True)


def _get(store, name: str):
    if store is None:
        return None
    try:
        return store.get_json(name)
    except Exception:  # noqa: BLE001
        log.warning("could not read %s", name, exc_info=True)
        return None


# --------------------------------------------------------------------------- writers (called by the functions)
def build_id() -> str:
    """Which build of the code is running (scripts/build_archive.sh writes guard/build.txt)."""
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "build.txt")) as f:
            return f.read().strip() or "unknown"
    except OSError:
        return "dev"


def _fn_info(role: str, payload) -> dict:
    p = payload if isinstance(payload, dict) else {}
    info = {"role": role, "build": build_id()}
    for k in ("run_id", "region", "resource_type", "shard"):
        if p.get(k) not in (None, ""):
            info[k] = p[k]
    if role == "orchestrator":
        info["kind"] = "alert" if p.get("only_watch") else "rule" if p.get("only_rule") else "full"
    if role == "event":
        info["entries"] = len(payload) if isinstance(payload, list) else 1
    return info


def fn_start(svc, role: str, payload) -> dict:
    """Written when an invocation begins. If this is newer than the last completed/failed record, the invocation is
    still running, timed out, or crashed before it could say so."""
    info = _fn_info(role, payload)
    _put(_store(svc), f"status/functions/{role}/started.json", {**info, "at": now_iso()})
    return info


def fn_ok(svc, role: str, info: dict, result=None) -> None:
    rec = {**info, "at": now_iso()}
    if isinstance(result, dict):
        for k in ("workers", "failed_dispatch", "resources_collected", "new", "resolved", "errors_total", "received", "relevant"):
            if isinstance(result.get(k), (int, float)):
                rec[k] = result[k]
    _put(_store(svc), f"status/functions/{role}/completed.json", rec)


def fn_fail(svc, role: str, info: dict, exc: BaseException) -> None:
    tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))[-1500:]
    rec = {**info, "at": now_iso(), "error": f"{type(exc).__name__}: {str(exc)[:400]}", "trace": tb}
    st = _store(svc)
    _put(st, f"status/functions/{role}/failed.json", rec)
    _put(st, f"status/failures/{role}/{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}_{secrets.token_hex(2)}.json", rec)
def mark_run(svc, run_id: str, kind: str, target: str, workers: int, failed: int, warnings: list[str],
             phase: str = "dispatched", started_at: str | None = None, plan: dict | None = None,
             dispatch_failures: list[dict] | None = None, continued: bool = False) -> dict:
    rec = {"run_id": run_id, "kind": kind, "target": target, "started_at": started_at or now_iso(), "workers": workers,
           "failed_dispatch": failed, "warnings": warnings[:10], "phase": phase, "plan": plan or {}}
    if continued:
        rec["dispatch_updated_at"] = now_iso()
    if dispatch_failures:
        rec["dispatch_errors"] = [{**{key: failure["payload"].get(key) for key in ("region", "resource_type", "shard")},
                                   "error": str(failure.get("error") or "No error message recorded.")[:400]}
                                  for failure in dispatch_failures[:100]]
    _put(_store(svc), LAST_RUN, rec)
    if kind == "full":
        _put(_store(svc), LAST_FULL, rec)
    return rec


def mark_event_batch(svc, summary: dict, error: str | None = None) -> None:
    errs = [str(e)[:300] for e in (summary.get("errors") or [])][:5]
    if error:
        errs.append(error[:300])
    store = _store(svc)
    record = {
        "at": now_iso(), "received": summary.get("received", 0), "relevant": summary.get("relevant", 0),
        "activity_recorded": summary.get("activity_recorded", 0), "audit_alerts": summary.get("audit_alerts", 0),
        "types": {t: ({"skipped": v["skipped"]} if v.get("skipped") else {k: n for k, n in v.items() if isinstance(n, (int, float))})
                  for t, v in (summary.get("types") or {}).items() if isinstance(v, dict)},
        "skipped": summary.get("skipped"), "errors": errs, "run_id": summary.get("run_id"), "region": summary.get("region")}
    _put(store, EVENT_FN, record)


def mark_alert(svc, watch_id: str, severity: str, source: str, resource: str, emailed: bool, detail: str = "") -> None:
    _put(_store(svc), f"status/alerts/{_SAFE.sub('_', watch_id)}.json", {
        "alert_id": watch_id, "matched_at": now_iso(), "severity": severity, "source": source,
        "resource": resource, "emailed": emailed, "detail": detail[:300]})


# --------------------------------------------------------------------------- readers (the admin function)
def _deployment(svc) -> dict | None:
    d = _get(svc.config_store, DEPLOYMENT)
    return d if isinstance(d, dict) else None


def _console(ns: str, bucket: str, region: str) -> str | None:
    if not (ns and bucket and region):
        return None
    return f"https://cloud.oracle.com/object-storage/buckets/{ns}/{bucket}/objects?region={region}"


def _bucket_name(store) -> str:
    return getattr(store, "bucket", "") or ""


def locations(svc, dep: dict | None) -> list[dict]:
    """Every place this tool saves something, with what is in it, so someone can navigate straight to it."""
    b = (dep or {}).get("buckets") or {}
    ns = (dep or {}).get("namespace") or getattr(svc.config_store, "namespace", "")
    region = (dep or {}).get("region") or getattr(getattr(svc, "ctx", None), "default_region", "") or ""
    cfg = b.get("config") or _bucket_name(svc.config_store)
    fnd = b.get("findings") or _bucket_name(_store(svc))
    hist = b.get("history") or _bucket_name(getattr(svc, "history_store", None))
    aud = b.get("audit") or _bucket_name(getattr(svc, "audit_store", None))
    rules = (dep or {}).get("rules_object") or svc.config_object

    def one(key, label, bucket, note, objects):
        return {"key": key, "label": label, "bucket": bucket, "namespace": ns, "region": region, "note": note,
                "url": _console(ns, bucket, region), "objects": objects}

    out = [
        one("config", "Config bucket", cfg, "Editable. The only place the Admin screen writes rules.", [
            {"name": rules, "what": "Rules, change alerts and event alerts. This is what the screen edits. The bucket keeps every earlier version."},
            {"name": "suppressions.json", "what": "Suppressed and resolved findings, with who and why."},
            {"name": DEPLOYMENT, "what": "Read-only description of this deployment (buckets, function OCIDs), written by Terraform."}]),
        one("findings", "Findings bucket", fnd, "Written by the scanner and the event function. Not edited by hand.", [
            {"name": "findings/", "what": "Findings of every run, one file per region, resource type and shard."},
            {"name": "summaries/", "what": "Per-worker results: resources checked and findings per rule, errors, duration."},
            {"name": "state/", "what": "Open findings and the last recorded configuration of every resource."},
            {"name": "runs/<run id>/", "what": "The plan of each run and a copy of the rules file it used (manifest.json, config.json)."},
            {"name": "event-runs/", "what": "One file per batch of Audit entries the event function handled."},
            {"name": "status/", "what": "The small status records behind this page (last run, last event batch, last time each alert matched)."}]),
    ]
    if hist:
        out.append(one("history", "History bucket (write-once)", hist, "Immutable. Records cannot be changed or deleted until retention ends.", [
            {"name": "changes/", "what": "Every configuration change, with Previous and New values, who and when."},
            {"name": "activity/", "what": "Audit events for the watched actions, with who, from where and when."},
            {"name": "audit-alerts/", "what": "One marker per Audit-log alert that fired (stops duplicates)."}]))
    if b.get("custom"):
        out.append(one("custom", "Custom code bucket", b["custom"], "Where customers upload custom checks (.py). Nothing runs until it is authorized on the Admin screen.", [
            {"name": "<check>.py", "what": "A custom check written with the OCI SDK. It runs in the custom function with a read-only identity, only while its SHA-256 matches the authorization in the rules file."}]))
    if aud:
        out.append(one("audit", "Admin activity bucket (write-once)", aud, "Immutable record of everything done on the Admin screen.", [
            {"name": "audit/<yyyy>/<mm>/<dd>/", "what": "One file per save, run or finding action: who, when, from where, exactly what changed."}]))
    return out


def _rules_file(svc) -> dict:
    out = {"object": svc.config_object, "bucket": _bucket_name(svc.config_store)}
    try:
        v = svc.config_store.list_versions(svc.config_object, 1)
        if v:
            out["last_modified"], out["size"] = v[0].get("modified"), v[0].get("size")
    except Exception:  # noqa: BLE001
        log.warning("could not list versions of the rules file", exc_info=True)
    return out


def function_status(svc) -> dict:
    """Per function role: last started / completed / failed, and the most recent failures."""
    st = _store(svc)
    out: dict = {}
    for role in FN_ROLES:
        rec = {k: _get(st, f"status/functions/{role}/{k}.json") for k in ("started", "completed", "failed")}
        fails = []
        if rec["failed"]:
            try:
                names = sorted((n for n in st.list(f"status/failures/{role}/") if n.endswith(".json")), reverse=True)[:5]
                fails = [x for x in (_get(st, n) for n in names) if x]
            except Exception:  # noqa: BLE001
                log.warning("could not list failures for %s", role, exc_info=True)
        if role == "worker":
            from .scan_retry import recovered
            if recovered(st, rec["failed"]):
                rec["failed"] = None
            fails = [f for f in fails if not recovered(st, f)]
        out[role] = {**rec, "recent_failures": [{k: v for k, v in f.items() if k != "trace"} | {"trace": (f.get("trace") or "")[-600:]} for f in fails]}
    return out


def _live_functions(svc) -> list[dict]:
    """NoSQL deployments have no deployment.json unless bootstrapped by hand; list the functions instead."""
    from .deployment import functions
    return functions(svc.ctx) if getattr(svc, "ctx", None) else []


def overview(svc, doc: dict | None) -> dict:
    dep = _deployment(svc)
    alerts = {}
    watches = ((doc or {}).get("change_tracking") or {}).get("watch", [])
    for w in watches:
        m = _get(_store(svc), f"status/alerts/{_SAFE.sub('_', w['id'])}.json")
        if m:
            alerts[w["id"]] = m
    last, full = _get(_store(svc), LAST_RUN), _get(_store(svc), LAST_FULL)
    if full and full.get("run_id"):
        full["retry_429"] = _get(_store(svc), f"runs/{full['run_id']}/retry429-status.json")
    for r in (last, full):
        if r and r.get("run_id"):
            try:
                r["workers_finished"] = len([n for n in _store(svc).list(f"summaries/{_part(r['run_id'])}/run={r['run_id']}/")
                                             if n.endswith(".json")])
            except Exception:  # noqa: BLE001
                log.warning("could not count worker results", exc_info=True)
    return {"deployment": dep, "deployment_missing": dep is None, "locations": locations(svc, dep), "rules_file": _rules_file(svc),
            "last_run": last, "last_full_run": full, "event_function": _get(_store(svc), EVENT_FN),
            "functions": (dep or {}).get("functions") or _live_functions(svc), "connector": (dep or {}).get("connector"),
            "event_rules": (dep or {}).get("event_rules", []),
            "schedule": (dep or {}).get("schedule"), "alerts": alerts, "now": now_iso(),
            "function_status": function_status(svc), "build": build_id(), "run_active": active_run(svc)}


RUN_LOCK_SECONDS = 4500          # orchestrator (3600) + worker (900) limits: after this a run is treated as over


def active_run(svc) -> dict | None:
    """The run that is still going (workers not all finished and not timed out), or None.
    Used to stop a second manual run starting on top of it."""
    last = _get(_store(svc), LAST_RUN)
    if not last or not last.get("run_id"):
        return None
    if last.get("phase") == "dispatched":
        recovery = _get(_store(svc), f"runs/{last['run_id']}/retry429-status.json") or {}
        lease = _get(_store(svc), f"runs/{last['run_id']}/retry429-controller.json") or {}
        if recovery.get("phase") != "finished" and lease.get("until",0) > datetime.now(timezone.utc).timestamp():
            return {"run_id": last["run_id"], "kind": "recovery", "started_at":last.get("started_at"),
                    "workers":recovery.get("jobs",0), "finished":recovery.get("succeeded",0),
                    "ends_by":datetime.fromtimestamp(lease["until"],timezone.utc).isoformat()}
    try:
        started = datetime.fromisoformat(last.get("dispatch_updated_at") or last["started_at"])
    except (KeyError, ValueError, TypeError):
        return None
    limit = float(os.environ.get("RUN_LOCK_SECONDS", RUN_LOCK_SECONDS))
    elapsed = (datetime.now(timezone.utc) - started).total_seconds()
    if elapsed >= limit:
        return None
    try:
        done = len([n for n in _store(svc).list(f"summaries/{_part(last['run_id'])}/run={last['run_id']}/") if n.endswith(".json")])
    except Exception:  # noqa: BLE001
        done = 0
    workers = int(last.get("workers") or 0)
    if last.get("phase") != "dispatching" and workers and done >= workers:
        return None
    return {"run_id": last["run_id"], "kind": last.get("kind"), "started_at": last["started_at"], "workers": workers,
            "finished": done, "phase": last.get("phase"),
            "ends_by": (started + timedelta(seconds=limit)).isoformat(timespec="seconds")}


def _part(run_id: str) -> str:
    return f"dt={run_id[:4]}-{run_id[4:6]}-{run_id[6:8]}"


def _scan_issue_guidance(code: str, resource_type: str, operation: str | None, error: str) -> tuple[str, str, str]:
    if "too many open files" in error.lower():
        return ("Worker connection limit reached", "The worker ran out of file handles while opening a connection.",
                "Retry the affected scan after worker connections have been released. Check worker concurrency if this repeats.")
    if code == "IdcsConversionError":
        return ("Identity domain rejected credential lookup", "IAM could not retrieve the user's credential metadata.",
                "Check the identity domain status, network restrictions and scanner permissions. Other user attributes can still be checked.")
    if operation == "list_logs" and code in {"NotAuthorizedOrNotFound", "NotAuthorized", "Forbidden"}:
        return ("Regional log inventory unavailable", "A log group returned an access or lookup error.",
                "Check log group status and the worker's read access in this region. The affected checks remain incomplete.")
    if "Oracle Best Practices inventory incomplete" in error:
        return ("Incomplete Oracle Best Practices inventory", "One or more inventory calls failed.",
                "Inspect the listed collectors and OCI errors in the worker logs for this region. Retry after restoring access or capacity.")
    if code == "DomainNotFound":
        return ("Identity domain unavailable", "OCI could not find the identity domain associated with this user’s credentials.",
                "In Identity & Security → Domains, verify the user’s assigned domain and its status. If the domain is active, ask its administrator to verify the user’s identity mapping and share the OCI request ID.")
    if code in ("NotAuthorizedOrFoundKmsKey", "NotAuthorizedOrNotFoundKmsKey"):
        return ("Bucket encryption key unavailable", "Object Storage could not access the bucket’s encryption key. The key may be missing, disabled, or inaccessible to the service.",
                "Find the bucket’s assigned key in Vault. Check that the key is active and that Object Storage in this region has permission to use it. Ask the key owner to restore access before rerunning the scan.")
    if code == "TooManyRequests" or re.search(r"""['"]status['"]:\s*429\b""", error):
        return ("OCI request throttled (429)", "OCI rejected the request because the API was receiving too many calls.",
                "Retry after OCI request traffic falls. If it repeats, share the request ID with OCI Support.")
    if code == "CircuitBreakerError":
        return ("OCI calls paused after repeated failures", "The scanner temporarily stopped calling this OCI endpoint after repeated errors.",
                "Check the other errors for this resource type and region before retrying.")
    if code in ("NotAuthorizedOrNotFound", "NotAuthorized", "Forbidden"):
        if resource_type == "iam_user" and operation in ("list_api_keys", "list_auth_tokens", "list_customer_secret_keys"):
            return ("User credentials unavailable", "OCI could not list credentials for this user. The identity domain may not recognize the account, or the scanner may lack access to its credential metadata.",
                    "Open the user’s identity domain and confirm the account exists there. Check whether the account supports this credential type and whether the scanner can read its metadata.")
        if resource_type == "kms_key" and operation == "list_keys":
            return ("Vault keys unavailable", "The vault’s management endpoint could not list keys. The vault or endpoint may be unavailable, or the scanner may lack permission to list keys.",
                    "Open the vault in this region and check its status, compartment, and key list. If an administrator can list the keys, verify the scanner’s key permissions in that compartment.")
        return ("OCI access or resource lookup failed", "OCI could not find the resource or did not authorize this operation.",
                "Confirm the resource exists in the listed region and compartment, then verify the scanner’s permission for this operation.")
    if code in ("Timeout", "ReadTimeout", "ConnectTimeout", "TimeoutError") or "exceeded the time budget" in error:
        return ("Request timed out", "The service did not reply before the scan request timed out.",
                "Retry the scan. If it repeats, check the worker logs for the affected region.")
    if code in ("AttributeError", "TypeError"):
        return ("Scanner error", "The collector encountered an unexpected response or called an API incorrectly.",
                "Share the technical message and run ID with the Config Guard maintainer.")
    return ("Scan job error", "The worker reported an error while checking this resource or scope.",
            "Review the original error and share it with the Config Guard maintainer if it repeats.")


def scan_errors(svc) -> dict:
    """Read the per-worker summaries for the last full scan, including older runs' summary format."""
    st = _store(svc)
    full = _get(st, LAST_FULL)
    if not full or not full.get("run_id"):
        return {"run_id": None, "groups": [], "total": 0}
    run_id = full["run_id"]
    prefix = f"summaries/{_part(run_id)}/run={run_id}/"
    paths = {row["id"]: row.get("path") for row in (_get(st, f"runs/{run_id}/compartments.json") or [])}
    groups = {}
    followups = []
    omitted = 0
    total = shown = unread = affected = 0
    reviewed = 0
    with ThreadPoolExecutor(max_workers=10) as pool:
        if hasattr(st, "iter_json_objects"):
            jobs = (row for name, row in st.iter_json_objects(prefix) if name.endswith(".json"))
        else:
            jobs = pool.map(lambda name: _get(st, name), (name for name in st.list(prefix) if name.endswith(".json")))
        for job in jobs:
            reviewed += 1
            if not isinstance(job, dict):
                unread += 1
                continue
            omitted += job.get("health_omitted", 0)
            for item in job.get("health", []):
                followups.append({**item, "region": job.get("region"), "resource_type": job.get("resource_type"),
                                  "compartment": paths.get(item.get("compartment_id")) or item.get("compartment_id")})
            errors = list(job.get("errors") or [])
            total += max(len(errors), job.get("errors_total") or 0)
            attribution = job.get("changes") or {}
            issues = attribution.get("audit_issues") or []
            count = attribution.get("audit_errors") or 0
            if count:
                total += count
                for issue in issues or [{"error": "Audit lookup failed. This older worker saved only the count."}]:
                    errors.append({**issue, "audit_lookup": True})
            if job.get("changes_error"):
                errors.append({"error": job["changes_error"], "history": True})
                total += 1
            affected += bool(errors or job.get("errors_total"))
            for issue in errors:
                error = issue.get("error") or "No error message recorded."
                code = issue.get("code") or error.partition(":")[0]
                resource_type = job.get("resource_type") or "unknown"
                operation_match = re.search(r"""['"]operation_name['"]:\s*['"]([^'"]+)""", error)
                operation = issue.get("operation") or (operation_match[1] if operation_match else None)
                kind, reason, action = _scan_issue_guidance(code, resource_type, operation, error)
                if issue.get("history"):
                    kind = "Change history could not be saved"
                    reason = "The worker failed to save the detected configuration changes."
                    action = "Check the worker logs for this region before relying on its change history."
                if issue.get("audit_lookup"):
                    kind = "Audit attribution unavailable"
                    reason = "Compass could not retrieve or publish the Audit evidence for this change."
                    action = "Review the operation, compartment and OCI request ID below."
                framework = (kind in {"Worker connection limit reached", "OCI request throttled (429)", "OCI calls paused after repeated failures",
                                      "Request timed out", "Scanner error", "Change history could not be saved"}
                             or bool(re.search(r"too.?many.?requests|\b429\b|time.?out|timed out|time budget|circuitbreaker|functioninvoke|out of memory", error, re.I)))
                category = "Scan framework" if framework else "Resource checks"
                # Group a single vault outage across shards without dropping per-compartment evidence.
                if resource_type == "kms_key" and operation == "list_keys" and issue.get("resource_id"):
                    label = issue.get("vault_name") or "Vault"
                    kind = f"{kind} · {label} ({job.get('region')}, …{issue['resource_id'][-8:]})"
                if kind == "Worker connection limit reached":
                    kind = f"{kind} · {job.get('region')}"
                group = groups.setdefault((category, kind, resource_type), {
                    "category": category,
                    "kind": kind, "resource_type": resource_type, "action": action, "entries": [],
                })
                compartment = issue.get("compartment_id")
                request = re.search(r"""['"]opc-request-id['"]:\s*['"]([^'"]+)""", error)
                domain = re.search(r"\bocid1\.domain\.[a-zA-Z0-9._-]+", error) if code == "DomainNotFound" else None
                group["entries"].append({**{k: issue[k] for k in ("http_status", "exception_type", "trace", "service_message", "unavailable_fields") if issue.get(k)},
                                         "code": code, "job_rules": list(job.get("rules") or {}) if not issue.get("rule_id") else [],
                                         "region": job.get("region"), "shard": job.get("shard"),
                                         "compartment": paths.get(compartment) or compartment,
                                         "rule_id": issue.get("rule_id"), "resource_id": issue.get("resource_id"),
                                         "request_id": issue.get("request_id") or (request[1] if request else None),
                                         "operation": operation, "reason": reason, "action": action,
                                         "resource_type": "vault" if resource_type == "kms_key" and operation == "list_keys" else resource_type,
                                         "domain_id": domain[0] if domain else None,
                                         "resource_name": issue.get("vault_name") or issue.get("resource_name"), "error": error})
                shown += 1
    expected = full.get("workers") or 0
    clean = max(0, reviewed - unread - affected)
    coverage = round(100 * clean / expected, 2) if expected and reviewed <= expected else None
    return {"run_id": run_id, "total": total, "affected_jobs": affected, "unread_jobs": unread,
            "clean_job_pct": coverage, "missing_jobs": max(0, expected - reviewed),
            "jobs_reviewed": reviewed - unread, "jobs_expected": full.get("workers") or 0,
            "missing_details": total - shown, "health": followups, "health_omitted": omitted,
            "groups": sorted(groups.values(), key=lambda group: (-len(group["entries"]), group["kind"], group["resource_type"]))}


def rule_detail(svc, doc: dict | None, rule_id: str) -> dict:
    """What the last full run did for one rule, region by region."""
    rule = next((r for r in (doc or {}).get("rules", []) if r.get("id") == rule_id), None)
    if rule is None:
        return {"error": f"{rule_id!r} is not in the saved rules"}
    types = set(rule.get("resource_types") or ([rule["resource_type"]] if rule.get("resource_type") else []))
    full = _get(_store(svc), LAST_FULL)
    if not full:
        return {"rule_id": rule_id, "run": None, "rows": [], "note": "No full run has been recorded yet."}
    run_id = full["run_id"]
    prefix = f"summaries/{_part(run_id)}/run={run_id}/"
    names = [n for n in _store(svc).list(prefix) if n.endswith(".json")]
    if types:
        names = [n for n in names if any(f"/type={t}/" in n for t in types)]
    with ThreadPoolExecutor(max_workers=8) as ex:
        docs = [d for d in ex.map(lambda n: _get(_store(svc), n), names[:200]) if isinstance(d, dict)]
    rows, errors = [], 0
    for d in docs:
        st = (d.get("rules") or {}).get(rule_id)
        if st is None:
            continue
        errs = [e for e in (d.get("errors") or []) if e.get("rule_id") in (None, rule_id)]
        errors += len(errs)
        rows.append({"region": d.get("region"), "type": d.get("resource_type"), "evaluated": st.get("evaluated", 0),
                     "non_compliant": st.get("non_compliant", 0), "errors": [e.get("error") for e in errs][:3],
                     "completed_at": d.get("completed_at")})
    rows.sort(key=lambda r: (r["region"] or "", r["type"] or ""))
    return {"rule_id": rule_id, "run": {"run_id": run_id, "started_at": full.get("started_at")}, "rows": rows,
            "totals": {"evaluated": sum(r["evaluated"] for r in rows), "non_compliant": sum(r["non_compliant"] for r in rows),
                       "errors": errors}, "truncated": len(names) > 200}


def _age(iso: str | None) -> str:
    try:
        t = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except ValueError:
        return "at an unknown time"
    s = int((datetime.now(timezone.utc) - t).total_seconds())
    return "just now" if s < 90 else f"{s // 60} minutes ago" if s < 7200 else f"{s // 3600} hours ago" if s < 172800 else f"{s // 86400} days ago"


def _event_checks(svc, add, live: list[str]) -> None:
    ev = _get(_store(svc), EVENT_FN)
    if ev is None:
        add(False, "The event function has not recorded a batch yet. Check in the Console that the connector exists and is active, and that the event function has no errors.")
        return
    add(True, f"The event function last handled a batch {_age(ev.get('at'))}, with {ev.get('received', 0)} Audit entries, {ev.get('relevant', 0)} of them relevant.")
    for e in ev.get("errors") or []:
        add(False, f"That batch reported an error: {e}")
    for t in live:
        r = (ev.get("types") or {}).get(t)
        if r and r.get("skipped"):
            add(False, f"In that batch, {t.replace('_', ' ')} was skipped: {r['skipped']}")


def explain(svc, doc: dict | None, alert_id: str) -> dict:
    """Why did (or didn't) this alert fire? A list of checks, each ok / not ok / for information."""
    from .admin import is_event_watch
    w = next((x for x in ((doc or {}).get("change_tracking") or {}).get("watch", []) if x.get("id") == alert_id), None)
    checks: list[dict] = []

    def add(ok, text):
        checks.append({"ok": ok, "text": text})

    if w is None:
        add(False, "This alert is not in the saved rules file. Press Review & save, then try again.")
        return {"alert_id": alert_id, "checks": checks}
    add(True, "It is in the saved rules file.")
    if w.get("enabled", True) is False:
        add(False, "The alert is switched off. Changes are still recorded, but nobody is notified.")
    else:
        add(True, "The alert is on.")
    min_sev = ((doc or {}).get("settings") or {}).get("min_notification_severity", "LOW")
    from .ruleset import SEV_RANK
    if SEV_RANK.get(w.get("severity", "MEDIUM"), 0) < SEV_RANK.get(min_sev, 0):
        add(False, f"Its severity ({w.get('severity')}) is below the minimum notification severity ({min_sev}), so a match is recorded but not emailed.")
    else:
        add(True, f"Its severity ({w.get('severity', 'MEDIUM')}) is at or above the minimum notification severity ({min_sev}).")
    if w.get("audit_events"):
        names = w.get("audit_event_name") or ", ".join(e.split(".")[-1] for e in w["audit_events"])
        add(None, f"It fires when the Audit log records {names}. The event function checks the Audit entries the connector delivers.")
        _event_checks(svc, add, [])
    else:
        from .admin import _event_types
        types = w.get("resource_types") or []
        live = [t for t in types if t in _event_types()] if types else list(_event_types())
        scan = [t for t in types if t not in _event_types()] if types else ["every other tracked type"]
        nice = lambda t: t.replace("_", " ")  # noqa: E731
        if live:
            add(None, f"Captured as it happens: {', '.join(nice(t) for t in live)}. When the Audit log records a matching event (listed on the card), the event function reads that resource's current configuration and compares it with the last saved one.")
            _event_checks(svc, add, live)
        if scan:
            add(None, f"Not captured as it happens: {', '.join(nice(t) for t in scan)}. A change is found only when the scan compares configurations (scheduled scan, or Run now / Scan now).")
            full = _get(_store(svc), LAST_FULL)
            if full:
                add(True, f"The last full run started {_age(full.get('started_at'))}.")
            else:
                add(None, "No run has been recorded yet. This record is written by each run of this version, so it appears after the next scheduled run or after you press Run now. It does not mean no scan has ever run.")
    m = _get(_store(svc), f"status/alerts/{_SAFE.sub('_', alert_id)}.json")
    if m:
        add(True, f"It last matched {_age(m.get('matched_at'))} ({m.get('resource') or 'a resource'}), {'and an email was sent' if m.get('emailed') else 'but no email was sent (see the severity check above)'}.")
    else:
        add(None, "It has not matched anything since these records were introduced. A change must happen after the alert was saved.")
    return {"alert_id": alert_id, "checks": checks}
