"""Wires environment configuration into Services and routes an invocation by role."""
from __future__ import annotations

import logging
import os
import json
from dataclasses import replace
from time import perf_counter

import oci

from .context import OciContext
from .events import run_event_handler
from .orchestrator import run_orchestrator
from . import status
from .changes import AuditSource
from .store import FunctionDispatcher, ObjectStore, TopicNotifier
from .worker import Services, run_worker

_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logging.getLogger("guard").setLevel(_LEVEL)             # DEBUG adds per-step detail from this code only
for _noisy in ("oci", "urllib3", "requests", "circuitbreaker"):
    logging.getLogger(_noisy).setLevel(logging.WARNING)  # the SDK at DEBUG would log every HTTP header
_svc: Services | None = None


def _services(role: str) -> Services:
    global _svc
    if _svc is not None:
        return _svc
    env = os.environ
    ctx = OciContext.from_env()
    ns = env["NAMESPACE"]
    def open_data(name, **options):
        if env.get("DATA_BACKEND") == "nosql":
            from .nosql_store import NoSqlStore
            return NoSqlStore(ctx, name, compartment_id=env["DATA_COMPARTMENT"],
                              replica_regions=env.get("NOSQL_WRITE_REGIONS", "").split(","),
                              index_ready=env.get("NOSQL_INDEX_READY", "false").lower() == "true",
                              current_findings_ready=env.get("NOSQL_CURRENT_FINDINGS_READY", "false").lower() == "true",
                              **options)
        return ObjectStore(ctx, ns, name)

    findings_days = int(env.get("FINDINGS_TTL_DAYS", "0"))
    history_days = int(env.get("HISTORY_TTL_DAYS", "0"))
    audit_days = int(env.get("ADMIN_AUDIT_TTL_DAYS", "0"))
    svc = Services(
        ctx=ctx,
        store=open_data(env["FINDINGS_BUCKET"], retention={p: findings_days for p in
                        ("findings/", "summaries/", "runs/", "report-findings/")} | {"compute-launch-windows/": 2, "fleet-outbox/": 9}),
        config_store=open_data(env["CONFIG_BUCKET"], versions=True),
        notifier=TopicNotifier(ctx, ctx.default_region),
        default_topic_id=env.get("DEFAULT_TOPIC_ID", ""),
        shard_size=int(env.get("SHARD_SIZE", "100")),
        time_budget=max(30.0, float(env.get("FN_TIMEOUT_SECONDS", "300")) - 45.0),
        config_object=env.get("CONFIG_OBJECT", "rules.json"),
        history_store=open_data(env["HISTORY_BUCKET"], activity_table=env.get("ACTIVITY_TABLE"),
                               indexed_history_table=env.get("HISTORY_ROWS_TABLE"),
                               indexed_history_ready=env.get("HISTORY_ROWS_READY", "").lower() == "true",
                               retention={"": history_days}) if env.get("HISTORY_BUCKET") else None,
        audit_store=open_data(env["AUDIT_BUCKET"], retention={"": audit_days}) if env.get("AUDIT_BUCKET") else None,
        audit=AuditSource(ctx) if env.get("USE_AUDIT", "true").lower() != "false" else None,
        table_audit_store=ObjectStore(ctx, ns, env["NOSQL_TABLE_AUDIT"]) if env.get("NOSQL_TABLE_AUDIT") else None,
    )
    if env.get("CUSTOM_BUCKET"):
        svc.custom_store = ObjectStore(ctx, ns, env["CUSTOM_BUCKET"])       # read-only listing for the Admin screen
    if env.get("COMPASS_DOC_PREFIX"):
        from .page_documents import PageDocuments
        svc.store = PageDocuments(svc.store,ctx,ns,env["COMPASS_DOC_PREFIX"])
        svc.config_store = PageDocuments(svc.config_store,ctx,ns,env["COMPASS_DOC_PREFIX"])
    if env.get("OVERVIEW_SUMMARY_BUCKET") and role in ("admin", "worker", "orchestrator"):
        svc.overview_store = ObjectStore(ctx, ns, env["OVERVIEW_SUMMARY_BUCKET"])
    if env.get("V3_EVIDENCE_BUCKET"):
        from .evidence_archive import EvidenceArchive
        svc.archive = EvidenceArchive(ObjectStore(ctx, ns, env["V3_EVIDENCE_BUCKET"]), env["V3_TENANT"])
    if role in ("api", "admin", "orchestrator"):
        from .v3_reader import attach
        attach(svc, env)                         # findings, changes and Activity from v3 when V3_READ=true
    if role in ("worker", "event"):
        from .v3_sink import V3Sink
        svc.v3 = V3Sink.from_env(env)            # None unless V3_TABLE_PREFIX and V3_TENANT are set
    if role == "admin":
        svc.audit_alerts_enabled = env.get("AUDIT_ALERTS_ENABLED", "false").lower() == "true"
        if env.get("AUDIT_RELAY_REGISTRY_BUCKET"):
            svc.relay_registry = ObjectStore(ctx, ns, env["AUDIT_RELAY_REGISTRY_BUCKET"])
        svc.audit_alert_regions = {region.strip() for region in env.get("AUDIT_ALERT_REGIONS", "").split(",") if region.strip()}
    if role == "admin" and env.get("CUSTOM_FUNCTION_ID") and env.get("CUSTOM_POLICY_MANAGEMENT", "false").lower() == "true":
        from . import custom
        svc.policy_manager = custom.PolicyManager(ctx, env["CUSTOM_FUNCTION_ID"])
    if role == "worker" and env.get("CUSTOM_FUNCTION_ID"):
        from . import custom
        custom.set_runner(custom.RemoteRunner(ctx, env["CUSTOM_FUNCTION_ID"], env["CUSTOM_INVOKE_ENDPOINT"], ctx.default_region))
    if role == "orchestrator":
        svc.dispatcher = FunctionDispatcher(ctx, env["WORKER_FUNCTION_ID"], env["WORKER_INVOKE_ENDPOINT"],
                                            ctx.default_region)
        svc.continuation = FunctionDispatcher(ctx, env["FN_FN_ID"], env["WORKER_INVOKE_ENDPOINT"], ctx.default_region)
    if role == "admin" and env.get("ORCHESTRATOR_FUNCTION_ID"):
        disp = FunctionDispatcher(ctx, env["ORCHESTRATOR_FUNCTION_ID"], env["ORCHESTRATOR_INVOKE_ENDPOINT"], ctx.default_region)
        svc.run_rule = lambda rid, watch=False: disp._one({"only_watch": rid} if watch else {"only_rule": rid})
        svc.run_all = lambda: disp._one({"manual": True})       # the same full run the schedule starts
    _svc = svc
    return svc


def handle_api(method: str, url: str, headers: dict | None = None, body: bytes | None = None):
    """HTTP request from API Gateway (FN_ROLE=api or admin): returns (status, content type, body)."""
    role = os.environ.get("FN_ROLE", "api")
    if role == "admin":
        from .admin import identity, serve as serve_admin
        svc = _services("admin")
        if not getattr(svc, "table_audit_store", None) or method.upper() == "GET":
            return serve_admin(svc, method, url, headers, body)
        from .table_audit import Journal
        journal = Journal(svc.table_audit_store, identity(headers), "Admin API")
        try:
            return serve_admin(journal.service(svc), method, url, headers, body)
        finally:
            started = perf_counter()
            journal.flush()
            if journal.changes and "/change-suppressions" in (url or ""):
                logging.getLogger(__name__).info("Change suppression WORM archive timing %.3fs",
                                                 perf_counter() - started)
    from .viewer import serve
    return serve(_services("api"), method, url)


def _dispatch(role: str, svc, payload) -> dict:
    if role == "event":
        region = payload.get("audit_region") if isinstance(payload, dict) else None
        if hasattr(svc.history_store, "in_region"):
            svc = replace(svc, history_store=svc.history_store.in_region(region, ("activity/", "audit-alerts/", "changes/", "baseline/")))
        return run_event_handler(svc, payload)
    payload = payload if isinstance(payload, dict) else {}
    if role == "orchestrator":
        return run_orchestrator(svc, payload)
    if role == "worker":
        if hasattr(svc.store, "in_region"):
            region = payload.get("region")
            svc = replace(svc, store=svc.store.in_region(region, ("findings/",)),
                          history_store=svc.history_store.in_region(region, ("changes/", "baseline/")) if svc.history_store else None)
        if payload.get("operation") in ("backfill-deletion-audit", "backfill-config-audit"):
            from .deletion_audit import repair
            return repair(svc, payload)
        if "retry_429" in payload:
            from .scan_retry import run_attempt
            return run_attempt(svc, payload, run_worker)
        return run_worker(svc, payload)
    raise ValueError(f"unknown FN_ROLE {role!r}")


def _run_custom_role(payload) -> dict:
    """The custom function holds a read-only identity: it must not write anything, not even status records."""
    from . import custom
    env = os.environ
    ctx = OciContext.from_env()
    if env.get("DATA_BACKEND") == "nosql":
        from .nosql_store import NoSqlStore
        config = NoSqlStore(ctx, env["CONFIG_BUCKET"], compartment_id=env["DATA_COMPARTMENT"], versions=True)
    else:
        config = ObjectStore(ctx, env["NAMESPACE"], env["CONFIG_BUCKET"])
    approved = (config.get_json("rules.json") or {}).get("custom_checks") or []
    if not isinstance(payload, dict) or not any(
        all(entry.get(field) == payload.get(field) for field in ("name", "file", "sha256"))
        for entry in approved
    ):
        return {"ok": False, "error": "This custom check version is not approved."}
    return custom.run_custom(ctx, ObjectStore(ctx, env["NAMESPACE"], env["CUSTOM_BUCKET"]),
                             payload if isinstance(payload, dict) else {})


def _relay_audit(payload) -> dict:
    """Send the regional Connector Hub batch to the home event function."""
    from .events import entries_of
    ctx = OciContext.from_env()
    client = ctx.client(oci.functions.FunctionsInvokeClient, os.environ["EVENT_HOME_REGION"],
                        service_endpoint=os.environ["EVENT_INVOKE_ENDPOINT"],
                        retry_strategy=oci.retry.NoneRetryStrategy(), timeout=(5, 280))
    entries = entries_of(payload)
    client.invoke_function(os.environ["EVENT_FUNCTION_ID"], invoke_function_body=json.dumps(
        {"audit_region": ctx.default_region, "events": entries}), fn_invoke_type="sync")
    return {"forwarded": len(entries)}


def handle(payload) -> dict:
    """Run the function and record, in the findings bucket, that it started and whether it completed or failed."""
    role = os.environ.get("FN_ROLE", "orchestrator")
    if role == "custom":
        return _run_custom_role(payload)
    if role == "audit-relay":
        return _relay_audit(payload)
    invocation_started = perf_counter()
    svc = _services(role)
    if role == "orchestrator" and isinstance(payload, dict) and payload.get("advisory_refresh"):
        from .advisor import start, resume
        if payload["advisory_refresh"] == "start":
            start(svc)
            return {"status": "requested"}
        return resume(svc, payload["advisory_refresh"])
    journal = None
    if getattr(svc, "table_audit_store", None):
        from .table_audit import Journal, archive_oci_changes
        journal = Journal(svc.table_audit_store, f"Config Guard {role}", role)
        svc = journal.service(svc)
        if role == "orchestrator" and not (isinstance(payload, dict) and (payload.get("only_rule") or payload.get("only_watch") or "dispatch_page" in payload or payload.get("recover_429"))):
            regions = svc.store.replica_regions | {svc.ctx.default_region}
            try:
                archive_oci_changes(svc.ctx, svc.table_audit_store, svc.store.compartment_id, regions - {""})
            except Exception:  # Normal scans continue if OCI Audit is unavailable.
                logging.getLogger(__name__).exception("NoSQL administration audit collection failed")
    if role == "worker" and os.environ.get("COMPASS_PAGE_PREFIX") and getattr(svc,"next_page_retry",0) <= perf_counter():
        svc.next_page_retry = perf_counter()+300
        from .db.page_stores import PageStores
        from .db import connect
        try:
            db = connect(os.environ["V3_TABLE_PREFIX"],region=svc.ctx.default_region,compartment=os.environ["DATA_COMPARTMENT"])
            try:
                PageStores(db,os.environ["COMPASS_PAGE_PREFIX"]).drain(os.environ["V3_TENANT"])
            finally:
                db.handle.close()
        except Exception:
            logging.getLogger(__name__).exception("Page delivery retry deferred")
    from . import scan_outcome
    info = status.fn_start(svc, role, payload)
    try:
        if role == "orchestrator":
            from copy import copy
            svc = copy(svc)
            svc.time_budget = max(0, svc.time_budget - (perf_counter() - invocation_started))
        result = _dispatch(role, svc, payload)
        if role == "orchestrator":
            scan_outcome.finish(svc, payload, result)
        if role == "worker" and payload.get("defer_finalize") and "retry_429" not in payload:
            from .scan_retry import has_throttle, note
            if has_throttle(result):
                note(svc.store, payload)
        status.fn_ok(svc, role, info, result)
        return result
    except Exception as e:  # noqa: BLE001 - recorded, then re-raised so Functions still sees the failure
        if role == "orchestrator" and not isinstance(e, scan_outcome.ScanRejected):
            scan_outcome.record(svc, payload, "startup")
        status.fn_fail(svc, role, info, e)
        if role == "worker" and payload.get("defer_finalize") and "retry_429" not in payload:
            from .scan_retry import note, throttled
            if throttled(e):
                note(svc.store, payload)
        raise
    finally:
        try:
            if journal:
                journal.flush()
        finally:
            if role == "worker":
                svc.ctx.close_clients()
