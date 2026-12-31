"""Orchestrator: validate rules, snapshot the run, fan out one worker per (region, type, shard)."""
from __future__ import annotations

import dataclasses
import json
import logging
import math
import os
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone


from . import plugins, report_archive, status
from .collectors import REGISTRY
from . import custom
from .compartments import CompartmentNames, CompartmentTree
from .plugin_api import SCAN_CHECKS, all_plugins
from .ruleset import ConfigError, RuleSet
from .worker import Services, run_partition, shard_of

log = logging.getLogger("guard.orchestrator")


def new_run_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(2)


def plan_run(ruleset: RuleSet, tree: CompartmentTree, regions: list[str], home_region: str,
             run_id: str, shard_size: int, prune: bool,
             present: dict | None = None, observed: dict | None = None) -> tuple[list[dict], list[str]]:
    """One job per (region, resource type, shard). `present` maps (region, Search type) to the compartments that hold
    that type; when given, compartments outside it are not planned at all (see collect_presence)."""
    payloads: list[dict] = []
    warnings: list[str] = []
    for rule in ruleset.active():
        _, unresolved = ruleset.scope(rule, tree)
        if unresolved:
            warnings.append(f"rule {rule.id}: compartments not found: {unresolved}")
    for rtype in ruleset.resource_types():
        if rtype.startswith("plugin:"):
            scan = SCAN_CHECKS[rtype[7:]]
            tenancy_level, global_service, sharded = scan.scope == "tenancy", scan.scope == "tenancy", scan.sharded
        else:
            cls = REGISTRY[rtype]
            tenancy_level, global_service, sharded = cls.tenancy_level, cls.global_service, not cls.tenancy_level
        targets = [home_region] if global_service else regions
        for region in targets:
            if not (ruleset.rules_for(rtype, region) or ruleset.tracking_enabled_for(rtype, region)):
                continue
            if not sharded:
                shards = 1
                if not ruleset.needed_compartments(rtype, region, tree) and not tenancy_level:
                    continue
            else:
                have = None
                needed = ruleset.needed_compartments(rtype, region, tree)
                # The Search result must not change where the worker reads its open findings.
                shards = max(1, math.ceil(len(needed) / shard_size))
                have = None if (present is None or rtype.startswith("plugin:")) else present.get((region, getattr(cls, "search_type", None)))
                if have is not None:
                    needed = needed & (have | (observed or {}).get((region, rtype), set()))
                if not needed:
                    continue
            for shard in range(shards):
                job = {"run_id": run_id, "region": region, "resource_type": rtype,
                       "shard": shard, "shards": shards, "prune": prune}
                if sharded and have is not None:
                    # Search already told us which compartments hold this type: hand the worker exactly those
                    mine = sorted(c for c in needed if shard_of(c, shards) == shard)
                    if not mine:
                        continue
                    job["compartments"], job["prune"] = mine, False
                payloads.append(job)
    return payloads, warnings


def run_orchestrator(svc: Services, event: dict | None = None) -> dict:
    deadline = time.monotonic() + svc.time_budget
    if (event or {}).get("recover_429"):
        from .scan_retry import recover
        return recover(svc, event, deadline)
    if "dispatch_page" in (event or {}):
        return _resume_dispatch(svc, event, deadline)
    ctx = svc.ctx
    plugin_errors = plugins.load_all()
    if plugin_errors:
        _admin_alert(svc, "plugin(s) failed to load", "\n".join(f"{p}: {e}" for p, e in plugin_errors.items()))
    raw = svc.config_store.get(svc.config_object)
    if raw is None:
        msg = f"rules object {svc.config_object!r} not found in the config bucket"
        _admin_alert(svc, "rules file missing", msg)
        return {"status": "error", "error": msg}
    from .pa_catalog import normalize, public_id
    try:
        cfg_document = json.loads(raw)
    except ValueError:
        return {"status": "invalid_config", "errors": ["rules file is not valid JSON"]}
    if isinstance(cfg_document, dict):
        cfg_document = normalize(cfg_document)
        if isinstance(cfg_document.get("rules"), list) and not any(
                r.get("id") == "AD-033" for r in cfg_document["rules"] if isinstance(r, dict)):
            cfg_document["rules"].append({'id': 'AD-033', 'name': 'Container repository without a push for 90 days', 'plugin': 'stale_repository', 'severity': 'LOW', 'enabled': True, 'categories': ['Anomaly Activity'], 'description': "Checks each repository's last image push in the daily regional inventory."})
        raw = json.dumps(cfg_document)
    only_rule = public_id(str((event or {}).get("only_rule") or "").strip())
    only_watch = str((event or {}).get("only_watch") or "").strip()
    if only_watch:      # on-demand tracking scan for one change alert's resource types; no rules are evaluated
        try:
            full = json.loads(raw)
        except ValueError:
            return {"status": "invalid_config", "errors": ["rules file is not valid JSON"]}
        ct = full.get("change_tracking") or {}
        mine = [w for w in ct.get("watch", []) if w.get("id") == only_watch]
        if not mine:
            return {"status": "error", "error": f"change alert {only_watch!r} was not found in the saved rules"}
        if mine[0].get("enabled", True) is False or mine[0].get("audit_events"):
            return {"status": "error", "error": f"change alert {only_watch!r} cannot be scanned (switched off or Audit-log based)"}
        watch_types = tuple(mine[0].get("resource_types") or ())
        full["rules"] = [{**r, "enabled": False} for r in full.get("rules", [])[:1]]    # the schema needs one; it is switched off
        raw = json.dumps(full)
    if only_rule:       # on-demand run of one rule: same code and settings as a scheduled run, nothing else
        try:
            full = json.loads(raw)
        except ValueError:
            return {"status": "invalid_config", "errors": ["rules file is not valid JSON"]}
        if only_rule == "NIST-*":
            mine = [r for r in full.get("rules", []) if r.get("id", "").startswith("NIST-") and r.get("enabled", True)]
        else:
            mine = [r for r in full.get("rules", []) if r.get("id") == only_rule]
        if not mine:
            return {"status": "error", "error": f"rule {only_rule!r} was not found in the saved rules"}
        if mine[0].get("enabled", True) is False:
            return {"status": "error", "error": f"rule {only_rule!r} is switched off"}
        full["rules"] = mine
        full["change_tracking"] = {**(full.get("change_tracking") or {}), "enabled": False, "watch": []}
        raw = json.dumps(full)
    try:
        try:
            bad = custom.sync_custom(json.loads(raw))
        except ValueError:
            bad = []                                      # invalid JSON is reported by from_json below
        if bad:
            raise ConfigError(bad)
        ruleset = RuleSet.from_json(raw, known_types=set(REGISTRY), known_plugins=all_plugins())
        if only_watch and watch_types:
            ruleset.tracking = dataclasses.replace(ruleset.tracking, resource_types=watch_types)
    except ConfigError as e:
        _admin_alert(svc, "rules file is invalid - no scan was run", "\n".join(e.errors[:50]))
        return {"status": "invalid_config", "errors": e.errors}

    if ruleset.tracking.enabled and svc.history_store is None:
        _admin_alert(svc, "change tracking is enabled but no history bucket is configured",
                     "Set HISTORY_BUCKET (the WORM bucket created by Terraform). Changes are not being recorded.")
    try:
        from .worker import flush_stale_digests
        flush_stale_digests(svc, "", ruleset.max_per_notification)
    except Exception:  # noqa: BLE001 - never block a new run on an old email
        log.warning("could not send the pending digest of an earlier run", exc_info=True)
    if not (only_rule or only_watch) and getattr(svc.store, "current_findings_ready", False):
        try:
            from .viewer import build_overview_snapshot
            build_overview_snapshot(svc)
        except Exception:
            log.warning("could not refresh the findings overview snapshot", exc_info=True)
    if not (only_rule or only_watch) and getattr(svc, "continuation", None):
        from .advisor import start
        try:
            start(svc)
        except Exception:
            log.exception("Cloud Advisor refresh could not start")
    run_id = new_run_id()
    home = ctx.home_region
    regions = ctx.subscribed_regions()
    tree = CompartmentTree.load(ctx)
    try:
        CompartmentNames.save_tree(svc.store, tree)      # free refresh of the OCID -> name cache
        if getattr(svc.history_store, "indexed_history_ready", False):
            CompartmentNames.save_tree(svc.history_store, tree)
    except Exception:  # noqa: BLE001 - best effort
        log.warning("could not refresh the compartment name cache", exc_info=True)
    payloads, warnings = plan_run(ruleset, tree, regions, home, run_id, svc.shard_size, False)
    pruning = {"mode": "direct scan", "searches": 0, "jobs_without_pruning": len(payloads)}
    payloads.sort(key=lambda job: not job["resource_type"].startswith(("plugin:cis_", "plugin:obp_", "plugin:risk_")))
    pruning["jobs"] = len(payloads)
    scan_started_at = datetime.now(timezone.utc).isoformat(timespec="microseconds")
    fleet_run = os.getenv("FLEET_SOURCE") == "1" and not (only_rule or only_watch or (event or {}).get("manual"))
    if fleet_run:
        from .fleet import cycle_for
        from .viewer import read_manual_states
        try:
            states = read_manual_states(svc, strict=True)
            svc.store.put_json(f"runs/{run_id}/fleet-manual.json", {
                key: {k: item[k] for k in ("state", "at", "expires_on") if k in item}
                for key, item in states.items()})
        except Exception:
            fleet_run = False
            log.exception("Fleet snapshot unavailable for %s", run_id)
    for p in payloads:
        if fleet_run:
            p["fleet"] = True
        p["jobs"] = len(payloads)       # lets the last worker to finish know the run is complete
        if not (only_rule or only_watch) and getattr(svc, "continuation", None):
            p["defer_finalize"] = True
        p["scan_started_at"] = scan_started_at
    trigger = ("alert " + only_watch) if only_watch else ("Scan now of rule " + only_rule) if only_rule else "full scan (schedule or Run now)"
    for p in payloads:
        p["trigger"] = trigger
    if only_rule or only_watch:
        for p in payloads:
            p["partial"] = True         # keep every other rule's open findings exactly as they are

    svc.store.put(f"runs/{run_id}/config.json", raw, "application/json")
    svc.store.put_json(f"runs/{run_id}/compartments.json", tree.to_list())
    from .scan_outcome import artifact_hash
    svc.store.put_json(f"runs/{run_id}/manifest.json", {
        "artifact_hashes": {"config.json": artifact_hash(json.loads(raw)),
                            "compartments.json": artifact_hash(tree.to_list()),
                            "plan": artifact_hash(payloads)},
        "run_id": run_id, "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "regions": regions, "home_region": home, "rules": [r.id for r in ruleset.active()],
        "search_prune": False, "pruning": pruning, "warnings": warnings,
        "change_tracking": {"enabled": ruleset.tracking.enabled and svc.history_store is not None,
                            "types": list(ruleset.tracking.resource_types) if ruleset.tracking.enabled else [],
                            "audit": ruleset.tracking.use_audit and svc.audit is not None,
                            "watches": [w.id for w in ruleset.tracking.watches]}, "plugin_errors": plugin_errors, "worker_invocations": len(payloads),
        "plan": payloads})
    log.info("run %s plan: %d worker jobs", run_id, len(payloads))
    if fleet_run:
        try:
            svc.store.put_new(f"fleet-outbox/{cycle_for(run_id)}/{run_id}/pending", "{}")
        except Exception:
            log.exception("Fleet outbox unavailable for %s", run_id)
    for p in payloads:
        log.debug("job %s", {k: v for k, v in p.items() if k in ("region", "resource_type", "shard", "shards", "partial")})
    kind = "alert" if only_watch else "rule" if only_rule else "full"
    target = only_watch or only_rule or ""
    # Record the run BEFORE starting workers: a run that is cut off while dispatching is still visible, with how many
    # workers it planned.
    first = status.mark_run(svc, run_id, kind, target, len(payloads), 0, warnings, phase="dispatching", plan=pruning)
    # Discovery and snapshot creation have already consumed part of this invocation.
    if getattr(svc, "continuation", None):
        svc.store.put_json(f"runs/{run_id}/dispatch-0.json", {"first":first, "pending":payloads, "failed":[], "stalled":0})
        return _resume_dispatch(svc, {"run_id":run_id, "dispatch_page":0}, deadline)
    return _dispatch_page(svc, first, payloads, [], deadline, 0, 0)


def _resume_dispatch(svc, event, deadline):
    run_id, page = event["run_id"], int(event["dispatch_page"])
    key = f"runs/{run_id}/dispatch-{page}"
    state = svc.store.get_json(key + ".json")
    if not state:
        raise ValueError("Dispatch checkpoint is unavailable")
    if svc.store.get_json(key + "-done.json"):
        return {"status": "already started", "run_id": run_id}
    lease_key = key + "-started.json"
    old, tag = svc.store.get_with_etag(lease_key)
    now = time.time()
    lease = json.dumps({"until": now + max(1, deadline - time.monotonic()) + 60})
    if old:
        until = json.loads(old).get("until")
        claimed = until is not None and until <= now and svc.store.put_if_match(lease_key, lease, tag)
    else:
        claimed = svc.store.put_new(lease_key, lease)
    if not claimed:
        return {"status": "already started", "run_id": run_id}
    first = state["first"]
    status.mark_run(svc, run_id, first["kind"], first["target"], first["workers"], len(state["failed"]),
                    first["warnings"], phase="dispatching", started_at=first["started_at"], plan=first["plan"], continued=True)
    pending = state["pending"]
    completed = []
    if old and not svc.store.get_json(key + "-receipt.json"):
        # A timed-out invocation may have submitted work before saving its receipt.
        # Read only the batch that invocation could have touched.
        prefix = f"summaries/{run_partition(run_id)}/run={run_id}/"
        completed = [job for job in pending[:64] if svc.store.get_json(
            prefix + f"region={job['region']}/type={job['resource_type']}/shard={job['shard']}.json")]
    result = _dispatch_page(svc, first, pending, state["failed"], deadline, page, state["stalled"], completed)
    svc.store.put_json(key + "-done.json", result)
    return result


def _dispatch_page(svc, first, pending, previous_failures, deadline, page, stalled, completed=()):
    run_id, kind, target = first["run_id"], first["kind"], first["target"]
    pruning, warnings, workers = first["plan"], first["warnings"], first["workers"]
    continuation = getattr(svc, "continuation", None)
    batch = pending[:64] if continuation else pending
    remaining = pending[len(batch):]
    receipt_key = f"runs/{run_id}/dispatch-{page}-receipt.json"
    receipt = svc.store.get_json(receipt_key) if continuation else None
    if receipt is None:
        to_submit = [p for p in batch if p not in completed]
        failures = svc.dispatcher.dispatch(to_submit, budget_s=max(0.0, deadline - time.monotonic() - 120.0))
        if continuation:
            failed_jobs = [f["payload"] for f in failures]
            svc.store.put_json(receipt_key, {"accepted": [p for p in batch if p not in failed_jobs],
                                            "failures": failures})
    else:
        failures = receipt["failures"]

    deferred = [f for f in failures if "time budget" in f["error"]]
    stalled = stalled + 1 if batch and len(deferred) == len(batch) else 0
    if (remaining or (deferred and stalled < 3)) and continuation:
        terminal = previous_failures + [f for f in failures if "time budget" not in f["error"]]
        if stalled >= 3:
            terminal += deferred
            deferred = []
            stalled = 0
        next_jobs = [f["payload"] for f in deferred] + remaining
        next_page = page + 1
        svc.store.put_json(f"runs/{run_id}/dispatch-{next_page}.json", {
            "first": first, "pending": next_jobs,
            "failed": terminal, "stalled": stalled})
        handoff = svc.continuation.dispatch([{"run_id": run_id, "dispatch_page": next_page}],
                                            budget_s=max(0.0, deadline - time.monotonic() - 10))
        if not handoff:
            log.info("run %s handed off %d pending jobs to page %d", run_id, len(next_jobs), next_page)
            return {"status": "dispatching", "run_id": run_id, "workers": workers, "pending": len(next_jobs)}
        log.error("run %s continuation failed: %s", run_id, handoff)
    failures = previous_failures + failures + [{"payload": p, "error":"not started: continuation handoff failed"} for p in remaining]
    log.info("run %s dispatched: %d failed to start", run_id, len(failures))
    not_started = [f for f in failures if "time budget" in str(f.get("error"))]
    if not_started:
        warnings = list(warnings) + [f"{len(not_started)} of {workers} jobs were not started before the orchestrator's time ran out; "
                                     "check the dispatch checkpoint and orchestrator logs."]
    status.mark_run(svc, run_id, kind, target, workers, len(failures), warnings, phase="dispatched",
                    started_at=first["started_at"], plan=pruning, dispatch_failures=failures, continued=page > 0)
    if failures:
        log.error("%d worker invocations failed to dispatch: %s", len(failures), failures[:3])
        _admin_alert(svc, f"{len(failures)} scans could not be started",
                     "\n".join(f"{f['payload']['region']}/{f['payload']['resource_type']}: {f['error']}"
                               for f in failures[:20]))
    if warnings:
        log.warning("rule warnings: %s", warnings)
    if kind == "full":
        if continuation:
            continuation._one({"recover_429":True, "run_id":run_id,
                               "not_before":time.time() + int(os.environ.get("RETRY_WORKER_SECONDS","900")) + 60})
        archive_deadline = min(deadline, time.monotonic() + 60)
        today = datetime.now(timezone.utc).date()
        for age in (1, 2):
            if time.monotonic() + 10 >= archive_deadline:
                break
            day = (today - timedelta(days=age)).isoformat()
            try:
                report_archive.compact_day(svc.store, day, archive_deadline)
            except Exception:  # reports can still read originals
                log.warning("Could not refresh report archive for %s", day, exc_info=True)
    return {"status": "dispatched", "run_id": run_id, "workers": workers,
            "failed_dispatch": len(failures), "warnings": warnings}


def _admin_alert(svc: Services, title: str, body: str) -> None:
    if not svc.default_topic_id:
        log.error("%s: %s", title, body)
        return
    try:
        svc.notifier.publish(svc.default_topic_id, f"OCI Config Guard: {title}", body[:20000])
    except Exception:  # noqa: BLE001
        log.exception("could not publish admin alert")
