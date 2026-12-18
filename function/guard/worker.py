"""Worker: scan one (region, resource type, shard), evaluate rules, persist, notify."""
from __future__ import annotations

import hashlib
import json
import logging
import time
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from . import findings as F
from . import custom, plugins
from .collectors import REGISTRY
from .collectors.base import error_details
from .compartments import CompartmentTree
from .changes import ChangeRecorder
from .conditions import evaluate, referenced_fields
from .finding_state import SUPPRESSIONS, is_suppressed
from .plugin_api import RESOURCE_CHECKS, SCAN_CHECKS, PluginContext
from .ruleset import SEV_RANK, RuleSet
from .scan_presence import remember_scan
from .v3_sink import guarded

log = logging.getLogger("guard.worker")


@dataclass
class Services:
    ctx: Any
    store: Any            # findings bucket
    config_store: Any     # rules bucket
    notifier: Any
    dispatcher: Any = None
    default_topic_id: str = ""
    shard_size: int = 100
    time_budget: float = 240.0   # seconds a worker may spend collecting
    config_object: str = "rules.json"
    history_store: Any = None    # WORM bucket for change records (None disables change tracking)
    run_rule: Any = None         # admin function only: starts a one-rule scan
    run_all: Any = None          # admin function only: starts a full run now
    audit_store: Any = None      # separate WORM bucket: who changed the rules (admin function only)
    audit: Any = None            # AuditSource (None: changes are timestamped with the scan time)
    table_audit_store: Any = None
    v3: Any = None               # V3Sink: also write the v3 tables (phase 3 dual write)
    archive: Any = None
    overview_store: Any = None


def shard_of(compartment_id: str, shards: int) -> int:
    return int(hashlib.sha1(compartment_id.encode()).hexdigest(), 16) % max(shards, 1)


def run_partition(run_id: str) -> str:
    return f"dt={run_id[:4]}-{run_id[4:6]}-{run_id[6:8]}"


def _open_findings(store, prefix, run_id, shard, shards, sharded, health=None):
    self_key = f"{prefix}shard={shard}.json"
    saved = store.get_json(self_key) or {}
    if not sharded or saved.get("shards") == shards:
        if health is not None:
            health.extend(saved.get("health", []))
        return saved.get("open", {})

    # Older scans could assign the same compartment to a different shard after pruning.
    backup = f"runs/{run_id}/open-{prefix}"
    if saved:
        store.put_new(f"{backup}shard={shard}.json", json.dumps(saved))
    states = [(self_key, saved)]
    for name in store.list(f"{prefix}shard="):
        if name == self_key:
            continue
        state = store.get_json(name) or {}
        if state.get("run_id") == run_id:
            state = store.get_json(f"{backup}{name.removeprefix(prefix)}") or state
        states.append((name, state))
    owned = {}
    for name, state in sorted(states, key=lambda entry: entry[1].get("updated", "")):
        if health is not None:
            health.extend(item for item in state.get("health", [])
                          if shard_of(item["compartment_id"], shards) == shard)
        for key, row in state.get("open", {}).items():
            compartment = row.get("compartment_id")
            if (compartment and shard_of(compartment, shards) == shard) or (not compartment and name == self_key):
                owned[key] = row
    return owned


def _resource_health(previous, errors, verified, collected, deletions, now, verified_lists=(), vault_deletions=None, complete=()):
    """Carry unresolved resource checks across scans, including partial and pruned scans."""
    def identity(item):
        return item["compartment_id"], item["resource_id"], item.get("rule_id"), item.get("operation")

    records = {identity(item): dict(item) for item in previous}
    failed = set()
    for issue in errors:
        if not issue.get("resource_id") or not issue.get("compartment_id"):
            continue
        key = identity(issue)
        if key in failed:
            continue
        failed.add(key)
        old = records.get(key, {})
        if old.get("closed"):
            old = {}
        records[key] = {k: issue.get(k) for k in ("compartment_id", "resource_id", "rule_id", "operation", "resource_name", "code")}
        records[key].update(first=old.get("first", now), last=now, count=old.get("count", 0) + 1)
        records[key]["resource_name"] = issue.get("vault_name") or issue.get("resource_name")
    for key, item in records.items():
        compartment, resource, rule, operation = key
        if key in failed or item.get("closed"):
            continue
        terminal = deletions.get((compartment, resource), {}).get("lifecycle_state")
        if operation == "list_keys":
            terminal = (vault_deletions or {}).get(resource, {}).get("lifecycle_state")
        if terminal in F.TERMINAL_STATES:
            item.update(closed=now, resolution="deleted")
        elif operation == "list_keys" and (compartment, resource) in verified_lists:
            item.update(closed=now, resolution="recovered")
        elif operation != "list_keys" and (compartment, resource) in collected and (
                not rule or (rule, resource) in verified):
            item.update(closed=now, resolution="recovered")
        elif (compartment in complete and operation != "list_keys" and not terminal
              and (compartment, resource) not in collected):
            item.update(resolution="inaccessible", reason="resource_not_collected")
        elif (compartment, resource) in collected and item.get("resolution") == "inaccessible":
            item.pop("resolution")
            item.pop("reason", None)
    # Keep the most recent closures behind outstanding checks within the worker's evidence limit.
    ordered = sorted(records.values(), key=lambda x: (not x.get("closed"), x.get("closed") or x["last"]), reverse=True)
    return ordered[:100], max(0, len(ordered) - 100)


def run_worker(svc: Services, payload: dict) -> dict:
    t0 = time.time()
    deadline = t0 + svc.time_budget
    plugins.load_all()
    run_id, region, rtype = payload["run_id"], payload["region"], payload["resource_type"]
    shard, shards = int(payload.get("shard", 0)), int(payload.get("shards", 1))
    config = svc.store.get_json(f"runs/{run_id}/config.json")
    custom.sync_custom(config)                  # authorized custom checks (the run's own copy of the rules pins their hashes)
    ruleset = RuleSet.from_dict(config)
    tree = CompartmentTree.from_list(svc.store.get_json(f"runs/{run_id}/compartments.json"), svc.ctx.tenancy_id)
    rules = ruleset.rules_for(rtype, region)
    now = F.now_iso()
    is_scan_plugin = rtype.startswith("plugin:")

    log.info("worker start run=%s region=%s type=%s shard=%s/%s rules=%s", run_id, region, rtype, shard, shards, [r.id for r in rules])
    scope = {r.id: ruleset.scope(r, tree)[0] for r in rules}
    track_ids = (ruleset.tracking_compartments(rtype, region, tree)
                 if not is_scan_plugin and svc.history_store is not None else frozenset())
    needed = set().union(*scope.values(), track_ids) if (scope or track_ids) else set()
    if is_scan_plugin:
        sharded = SCAN_CHECKS[rtype[7:]].sharded
    else:
        sharded = not REGISTRY[rtype].tenancy_level
    if sharded and payload.get("compartments") is not None:   # planned from an OCI Search presence map
        mine = sorted(c for c in needed if c in set(payload["compartments"]))
    else:
        mine = sorted(c for c in needed if shard_of(c, shards) == shard) if sharded else sorted(needed)

    recorder = None
    track_mine: list[str] = []
    prior: dict = {}
    current: dict[str, dict] = {}
    stats: dict[str, dict] = {r.id: {"evaluated": 0, "non_compliant": 0} for r in rules}
    errors: list[dict] = []
    errored: set[str] = set()
    incomplete: set[str] = set()
    unavailable_checks = {}
    errored_rules: set[tuple[str, str | None]] = set()
    resources: list[dict] = []
    custom_pending: list = []
    state_prefix = f"state/region={region}/type={rtype}/"
    state_key = f"{state_prefix}shard={shard}.json"
    health = []
    prev = _open_findings(svc.store, state_prefix, run_id, shard, shards, sharded, health)
    previously_open = {(row.get("rule_id"), row.get("resource_id")) for row in prev.values()}
    checked_at = {}
    tracked = {(item.get("rule_id"), item["resource_id"]) for item in health}
    verified = set()

    def add_violations(rule, violations, resource=None):
        check_time = collection_time if resource is not None else None
        for v in violations:
            f = F.build_plugin_finding(rule, v, run_id, region, resource, svc.ctx.tenancy_id, tree)
            if check_time:
                f["checked_at"] = check_time
            current[f["key"]] = f

    if is_scan_plugin:
        spec = SCAN_CHECKS[rtype[7:]]
        for rule in rules:
            ids = [c for c in mine if c in scope[rule.id]]
            if not ids:
                errored_rules.add((rule.id, None))      # not checked this time: keep what was found, do not resolve it
                if spec.custom or rule.id.startswith(("OBP-", "HRA-", "PA-")):
                    _runlog(svc, rule, spec, run_id, region, shard, payload, PluginContext(svc.ctx, region, tree, rule.id, {}, [], deadline),
                            time.time(), 0, None, "skipped: no compartment in this job is in the rule's scope, so your function was not called")
                continue
            pctx = PluginContext(svc.ctx, region, tree, rule.id, rule.settings, ids, deadline)
            pctx.trace = []
            t_rule = time.time()
            try:
                found = plugins.run_scan_check(spec, pctx)
            except Exception as e:  # noqa: BLE001 - customer code
                log.exception("plugin %s failed for rule %s", spec.name, rule.id)
                if spec.custom or rule.id.startswith(("OBP-", "HRA-", "PA-")):
                    _runlog(svc, rule, spec, run_id, region, shard, payload, pctx, t_rule, len(ids), None, str(e))
                errors.append({**error_details(e), "rule_id": rule.id, "compartment_id": None,
                               "error": f"plugin {spec.name}: {type(e).__name__}: {str(e)[:300]}"})
                errored_rules.add((rule.id, None))
                continue
            stats[rule.id]["evaluated"] = len(ids)
            stats[rule.id]["non_compliant"] = len(found)
            if spec.name == "stale_repository":
                from .registry_activity import record
                for violation in found:
                    record(svc.store, violation, now, region, svc.ctx.tenancy_id)
            add_violations(rule, found)
            if spec.custom or rule.id.startswith(("OBP-", "HRA-", "PA-")):
                custom_pending.append((rule, spec, pctx, t_rule, len(ids), len(found)))
    else:
        collector = REGISTRY[rtype](svc.ctx, region, tree, prune=bool(payload.get("prune", True)))
        extra = {row["compartment_id"] for row in prev.values() if row.get("compartment_id")}
        extra.update(item["compartment_id"] for item in health if not item.get("closed"))
        if track_ids:
            recorder = ChangeRecorder(svc, ruleset, tree, run_id, region, rtype, deadline)
            track_mine = ([svc.ctx.tenancy_id] if svc.ctx.tenancy_id in track_ids else []) \
                if collector.tenancy_level else [c for c in mine if c in track_ids]
            prior = recorder.load_states(track_mine)
            extra.update(c for c, st in prior.items() if st and st.get("items"))
        if rtype in ("vault", "kms_key"):
            planned = set(mine)
            collector.previous = [row for row in prev.values() if row.get("compartment_id") in planned]
            for item in health:
                if item.get("closed") or item["compartment_id"] not in planned:
                    continue
                if rtype == "vault":
                    collector.previous.append(item)
                elif item.get("operation") == "list_keys":
                    collector.previous.append({**item, "vault_id": item["resource_id"]})
        collection_time = F.now_iso()
        resources, errors = collector.collect(mine, deadline=deadline, extra_ids=extra)
        errored = {e["compartment_id"] for e in errors if not e.get("resource_id")}
        incomplete = {e["compartment_id"] for e in errors}
        partial = {e["resource_id"]: e for e in errors if e.get("unavailable_fields")}
        log.debug("collected %d %s in %d compartments (%d errors)", len(resources), rtype, len(mine), len(errors))
        for e in errors:
            log.debug("collect error in %s: %s", e.get("compartment_id"), e.get("error"))
        for rule in rules:
            spec = RESOURCE_CHECKS.get(rule.plugin) if rule.plugin else None
            pctx = PluginContext(svc.ctx, region, tree, rule.id, rule.settings, deadline=deadline) if spec else None
            required = referenced_fields(rule.condition or {}) if partial else set()
            for res in resources:
                if res["compartment_id"] not in scope[rule.id]:
                    continue
                issue = partial.get(res["id"])
                if rule.plugin == "cis_1_7" and issue and not set(issue["unavailable_fields"]).intersection(
                        {"lifecycle_state","is_federated","can_use_console_password","is_mfa_activated"}):
                    issue = None
                if issue and (rule.plugin or "" in required or required.intersection(issue["unavailable_fields"])):
                    unavailable_checks[(rule.id, res["id"])] = issue["error"]
                    continue
                stats[rule.id]["evaluated"] += 1
                if rule.plugin:
                    try:
                        found = plugins.run_resource_check(spec, res, pctx)
                    except Exception as e:  # noqa: BLE001 - customer code
                        from .cis_rules.sources import LogInventoryUnavailable
                        if isinstance(e, LogInventoryUnavailable) or isinstance(e, TimeoutError) and pctx.time_remaining() <= 0:
                            errors.append({**error_details(e.__cause__ or e), "rule_id":rule.id, "resource_id":None,
                                           "compartment_id":None, "error":f"plugin {rule.plugin}: {str(e)[:450]}"})
                            errored_rules.add((rule.id,None))
                            break
                        log.exception("plugin %s failed on %s", rule.plugin, res["id"])
                        errors.append({**error_details(e), "rule_id": rule.id, "resource_id": res["id"],
                                       "compartment_id": res["compartment_id"],
                                       "error": f"plugin {rule.plugin}: {type(e).__name__}: {str(e)[:300]}"})
                        errored_rules.add((rule.id, res["compartment_id"]))
                        continue
                    if (rule.id, res["id"]) in tracked:
                        verified.add((rule.id, res["id"]))
                    if found:
                        stats[rule.id]["non_compliant"] += 1
                        add_violations(rule, found, res)
                    if (rule.id, res["id"]) in previously_open:
                        checked_at[(rule.id, res["id"])] = collection_time
                    continue
                matched = evaluate(rule.condition, res) if rule.condition else None
                if (rule.id, res["id"]) in tracked:
                    verified.add((rule.id, res["id"]))
                log.debug("rule %s on %s %s: matched=%s", rule.id, rtype, res.get("id"), matched)
                if rule.violated(matched):
                    stats[rule.id]["non_compliant"] += 1
                    f = F.build_finding(rule, res, run_id)
                    f["checked_at"] = collection_time
                    current[f["key"]] = f
                elif (rule.id, res["id"]) in previously_open:
                    checked_at[(rule.id, res["id"])] = collection_time

    for rid, stt in stats.items():
        if rid == "CIS-1.7":
            stt["unassessed"] = sum(1 for rule_id, _ in unavailable_checks if rule_id == rid)
        log.debug("rule %s: evaluated=%d non_compliant=%d", rid, stt["evaluated"], stt["non_compliant"])
    by_id = {res["id"]: res for res in resources}
    failed = {(e.get("rule_id"), e.get("compartment_id"), e.get("resource_id")): e["error"] for e in errors
              if not e.get("unavailable_fields")}
    coverage_failures = {e["compartment_id"]: e["error"] for e in errors if e.get("incomplete_compartment")}
    failed_by_name = {(e["compartment_id"], e["resource_name"]): e["error"]
                      for e in errors if e.get("resource_name")}
    unconfirmed = {}

    for key, old in prev.items():
        rule, compartment, rid = old.get("rule_id"), old.get("compartment_id"), old.get("resource_id")
        if key in current or rule not in stats:
            continue
        resource = by_id.get(rid)
        update = None
        if not is_scan_plugin and resource is None and compartment in mine and compartment in scope[rule]:
            update = F.deletion_update(old, collector.deletions, collector.vault_deletions, collection_time)
        error = (unavailable_checks.get((rule, rid))
                 or failed.get((rule, compartment, rid)) or failed.get((rule, None, None))
                 or failed.get((None, compartment, rid)) or failed.get((None, compartment, None))
                 or failed_by_name.get((compartment, old.get("resource_name")))
                 or (coverage_failures.get(compartment) if resource is None and not update else None))
        if error:
            state, evidence = "ERROR", {"result": "scan_error", "message": error}
        elif (resource or old).get("compartment_id") not in scope[rule]:
            state, evidence = "NOT_CHECKED", {"result": "outside_rule_scope"}
        elif compartment not in mine:
            state, evidence = "NOT_CHECKED", {"result": "outside_scan_plan"}
        elif is_scan_plugin:
            continue
        elif update:
            unconfirmed[key] = {**old, "key": key, **update}
            continue
        elif resource is None:
            state, evidence = "NOT_FOUND", {"result": "resource_not_collected"}
        else:
            continue
        unconfirmed[key] = {**old, "key": key, "status": state, "observed_at": now, "scan_evidence": evidence}
    new, resolved, next_open = F.diff(current, prev, set(stats), errored, now, errored_rules, unconfirmed.keys())
    # Keep retries in the existing shard state. A successful check replaces or
    # resolves the finding through diff(), removing its queue entry automatically.
    for key, finding in unconfirmed.items():
        if finding["status"] == "NOT_FOUND":
            prior = prev[key].get("inaccessible", {})
            next_open[key] = {**prev[key], "inaccessible": {
                "first": prior.get("first", now), "last": now,
                "count": prior.get("count", 0) + 1,
                "reason": finding["scan_evidence"]["result"]}}
    dead_letters = [
        {**row["inaccessible"], "key": key, "resolution": "inaccessible",
         **{field: row.get(field) for field in ("rule_id", "resource_id", "resource_name", "compartment_id")}}
        for key, row in next_open.items() if row.get("inaccessible")
    ]
    if resolved or new:
        for finding in resolved:
            evidence = {"result": "no_matching_violation"}
            if finding["resource_id"] in by_id:
                evidence["configuration"] = by_id[finding["resource_id"]]
            finding["resolution_evidence"] = evidence
            check_time = checked_at.get((finding["rule_id"], finding["resource_id"]))
            if check_time:
                finding["checked_at"] = finding["resolved_at"] = check_time
        for finding in new:
            resource = by_id.get(finding["resource_id"])
            if resource is not None:
                finding["resource"] = resource
    if payload.get("partial"):          # a one-rule run must not forget what other rules found
        ran = {r.id for r in rules}
        next_open.update({k: v for k, v in prev.items() if v.get("rule_id") not in ran})

    part = f"{run_partition(run_id)}/run={run_id}/region={region}/type={rtype}/shard={shard}"
    profile_scan = rtype in ("plugin:risk_domain_admin", "plugin:risk_tenancy_admin")
    if profile_scan:
        from .privileged_access import publish_profiles
        for rule in rules:
            if not errors and scope[rule.id]:
                publish_profiles(svc.store, rule.id, run_id, (f for f in current.values() if f["rule_id"] == rule.id))
        new, resolved = [], []
    observations = [] if profile_scan else [*current.values(), *resolved, *unconfirmed.values()]
    lines = [json.dumps({**f, "run_id": run_id}, default=str, separators=(",", ":")) for f in observations]
    inventory_ref = None
    evidence_part = f"{part}-retry-{payload['retry_429']}" if "retry_429" in payload else part
    if svc.archive:
        inventory_ref = svc.archive.save(f"inventory/{evidence_part}.jsonl", "".join(json.dumps(r, default=str) + "\n" for r in resources))
        if lines:
            svc.archive.save(f"findings/{evidence_part}.jsonl", "\n".join(lines) + "\n")
    if lines:
        source = f"findings/{part}.jsonl"
        if "retry_429" in payload:
            previous = svc.store.get(source)
            if previous:
                svc.store.put_new(f"runs/{run_id}/retry-evidence/{region}/{rtype}/{shard}-{payload['retry_429']}.jsonl", previous)
                observed_keys = {f["key"] for f in observations}
                # Keep completed transitions from an earlier attempt after its open state advanced.
                for line in previous.splitlines():
                    item = json.loads(line)
                    if item.get("status") == "RESOLVED" and item.get("key") not in observed_keys:
                        lines.append(json.dumps(item, separators=(",",":")))
        svc.store.put(source, "\n".join(lines) + "\n", "application/x-ndjson")
        if hasattr(svc.store, "merge_finding"):
            from .current_findings import record_batch
            record_batch(svc.store, source, ({**f, "run_id": run_id} for f in observations))
    if not is_scan_plugin and sharded and getattr(collector, "search_type", None):
        scanned = set(mine)
        occupied = {row.get("compartment_id") for row in resources} | {row.get("compartment_id") for row in next_open.values()}
        checked = set() if payload.get("prune") or payload.get("partial") else scanned - incomplete
        remember_scan(svc.store, region, rtype, payload.get("scan_started_at") or now, checked, occupied & scanned)
    if not is_scan_plugin and (health or errors):
        failed_resources = {e.get("resource_id") for e in errors}
        collected = {(r["compartment_id"], r["id"]) for r in resources if r["id"] not in failed_resources}
        health, omitted = _resource_health(health, errors, verified, collected, collector.deletions, now,
                                           getattr(collector, "verified_lists", ()), collector.vault_deletions,
                                           set(mine) - incomplete if not payload.get("partial") else ())
    else:
        omitted = 0
    summary = {
        "run_id": run_id, "region": region, "resource_type": rtype, "shard": shard, "shards": shards,
        "scanned_compartments": len(mine), "resources_collected": len(resources),
        "rules": stats, "new": len(new), "open": len(current) - len(new), "resolved": len(resolved),
        "errors_total": len(errors), "errors": errors[:100],
        "health": [item for item in health if item.get("closed") or item["last"] != now] + dead_letters,
        "health_omitted": omitted,
        "duration_seconds": round(time.time() - t0, 1), "completed_at": F.now_iso(),
    }
    if len(errors) > 100:
        from .scan_retry import has_throttle
        summary["throttled"] = has_throttle({"errors":errors})
    if svc.v3 is not None:
        guarded(summary, "scan", svc.v3.scan, tree, resources, observations, run_id,
                f"findings/{evidence_part if svc.archive else part}.jsonl" if lines else None, inventory_ref)
    svc.store.put_json(f"summaries/{part}.json", summary)

    for rule, spec, pctx, t_rule, n_ids, n_found in custom_pending:
        _runlog(svc, rule, spec, run_id, region, shard, payload, pctx, t_rule, n_ids, n_found, None,
                new=[f for f in new if f["rule_id"] == rule.id], current=current, ruleset=ruleset, svc_topic=svc.default_topic_id)
    sent = 0 if profile_scan else _notify(svc, ruleset, rules, new, resolved, current, region, rtype, run_id,
                   svc.store.uri(f"findings/{part}.jsonl"), int(payload.get("jobs") or 0), shard)
    svc.store.put_json(state_key, {"run_id": run_id, "updated": now, "shards": shards, "open": next_open, "health": health})
    summary["notifications_sent"] = sent
    if recorder is not None:
        try:
            summary["changes"] = recorder.process(
                [r for r in resources if r["compartment_id"] in track_ids], track_mine, incomplete, prior,
                preserve=collector.preserve_ids(prior))
        except Exception as e:  # noqa: BLE001
            summary["changes_error"] = f"{type(e).__name__}: {str(e)[:300]}"
            svc.store.put_json(f"summaries/{part}.json", summary)
            log.exception("change recording failed for %s/%s", region, rtype)
            raise  # records are idempotent and state only advances on success, so a retry is safe
        svc.store.put_json(f"summaries/{part}.json", summary)
    log.info("scan done %s", {k: v for k, v in summary.items() if k not in ("rules", "errors", "health")})
    if not payload.get("defer_finalize") and _rebuild_summary_if_last(svc, run_id, int(payload.get("jobs") or 0)):
        send_digest(svc, run_id, ruleset.max_per_notification)       # the run is complete: one email per topic, not per job
    if payload.get("fleet"):
        from .fleet import capture
        try:
            capture(svc.store, payload, summary, observations, {f["key"] for f in new})
        except Exception:
            log.exception("Fleet worker receipt unavailable for %s", run_id)
    return summary


def _why_no_email(rule, found: int, new: list, current: dict, ruleset, default_topic) -> str:
    """Plain-language reason a custom rule's run did not lead to an email."""
    if found == 0:
        return "Your code returned no findings, so there is nothing to email."
    if rule.notify_mode == "none":
        return "The rule's notify setting is 'none'."
    mine = [f for f in current.values() if f["rule_id"] == rule.id]
    if not new and rule.notify_mode != "on_every_scan":
        return (f"{found} finding(s) already open from an earlier scan; emails go out only for NEW findings "
                "(set the rule to notify on every scan to repeat them).")
    ranks = [SEV_RANK[f["severity"]] for f in (new or mine)]
    if ranks and max(ranks) < SEV_RANK[ruleset.min_severity]:
        return f"Findings are below the minimum severity for notifications ({ruleset.min_severity})."
    if ruleset.topic_id(rule, default_topic) is None:
        return f"Notification topic {rule.notify_topic!r} is not configured."
    return ("Queued for this run's digest email: it is sent when every job of the run has finished "
            "(sooner or later runs send it after 90 minutes if a job never finishes).")


def _runlog(svc, rule, spec, run_id, region, shard, payload, pctx, t0, n_ids, found, error, new=None,
            current=None, ruleset=None, svc_topic=None) -> None:
    """One small record per custom-rule execution: what triggered it, what the function did, what came back and why
    an email did or did not follow. Best effort; read it on the Admin screen."""
    try:
        rec = {"at": F.now_iso(), "run_id": run_id, "rule_id": rule.id, "check": spec.name, "region": region,
               "shard": shard, "trigger": payload.get("trigger") or "event or older run", "compartments": n_ids,
               "seconds": round(time.time() - t0, 1), "input": rule.settings or {}, "calls": getattr(pctx, "trace", []),
               "outcome": "error" if error else "ok"}
        if error:
            rec["error"] = error[:600]
        else:
            rec["findings_returned"] = found
            rec["new_findings"] = len(new or [])
            rec["email"] = _why_no_email(rule, found, new or [], current or {}, ruleset, svc_topic)
        key = f"runlog/{rule.id}/{run_partition(run_id)}/run={run_id}-{region}-{shard}.json"
        svc.store.put_json(key, rec)
    except Exception:  # noqa: BLE001 - logging must never break a scan
        log.warning("could not write the run log", exc_info=True)


def _rebuild_summary_if_last(svc, run_id: str, jobs: int) -> bool:
    """When every worker of the run has written its result, pre-aggregate the last 7 days for the viewer. Doing this
    at the start of the run (as before) showed the previous run's findings until the cache expired.
    Returns True when the run is complete."""
    if not jobs:
        return False
    try:
        done = [n for n in svc.store.list(f"summaries/{run_partition(run_id)}/run={run_id}/") if n.endswith(".json")]
        if len(done) < jobs:
            return False
        from . import viewer
        viewer.build_findings_summary(svc, run_id=run_id)
        from .status import LAST_FULL
        last = svc.store.get_json(LAST_FULL) or {}
        if last.get("run_id") == run_id and svc.store.put_new(f"runs/{run_id}/cis-summary-started.json", "{}"):
            result = viewer.last_cis_outcomes(svc.store)
            if result and result["run_id"] == run_id:
                svc.store.put_json(viewer.CIS_SCAN_SNAPSHOT, result)
                viewer.refresh_overview_charts(svc)
        log.info("findings summary rebuilt after run %s (%d workers)", run_id, jobs)
    except Exception:  # noqa: BLE001 - best effort; the viewer falls back to reading the findings directly
        log.warning("could not rebuild the 7-day findings summary", exc_info=True)
        return False
    return True


def _claim_digest(svc, run_id: str) -> bool:
    """Exactly one worker (or the next run) sends a run's digest. A marker left by a failed send does not count."""
    marker = f"notify/run={run_id}/_sent"
    if svc.store.put_new(marker, json.dumps({"at": F.now_iso()}), "application/json"):
        return True
    try:
        if (svc.store.get_json(marker) or {}).get("failed"):
            svc.store.put(marker, json.dumps({"at": F.now_iso(), "retry": True}), "application/json")
            return True
    except Exception:  # noqa: BLE001
        pass
    return False


def _label(values: list[str], one: str, many: str) -> str:
    values = sorted({v for v in values if v})
    if len(values) <= 1:
        return values[0] if values else one
    return f"{len(values)} {many}"


def send_digest(svc, run_id: str, limit: int = 50) -> int:
    """One email per topic and kind for the whole run, instead of one per (region, check, shard) job."""
    prefix = f"notify/run={run_id}/"
    names = [n for n in svc.store.list(prefix) if n.endswith(".json") and not n.endswith("_sent")]
    if not names or not _claim_digest(svc, run_id):
        return 0
    merged: dict[str, dict[str, dict[str, dict]]] = defaultdict(lambda: {"new": {}, "resolved": {}})
    for n in sorted(names):
        doc = svc.store.get_json(n) or {}
        for it in doc.get("items", []):
            for f in it["findings"]:
                merged[it["topic"]][it["kind"]][f.get("key") or f"{f['rule_id']}|{f['resource_id']}"] = f
    sent = 0
    try:
        for topic, groups in merged.items():
            for kind, label in (("new", "violation(s)"), ("resolved", "resolved finding(s)")):
                items = list(groups[kind].values())
                if not items:
                    continue
                region = _label([f.get("region") for f in items], "all regions", "regions")
                rtype = _label([f.get("check") or f.get("resource_type") for f in items], "", "checks")
                title, body = F.format_notification(region, rtype, run_id, label, items, limit,
                                                    svc.store.uri(f"findings/{run_partition(run_id)}/run={run_id}/"))
                svc.notifier.publish(topic, title, body)
                sent += 1
    except Exception:
        log.exception("could not send the digest for run %s", run_id)
        svc.store.put(f"{prefix}_sent", json.dumps({"at": F.now_iso(), "failed": True}), "application/json")
        raise
    log.info("digest for run %s: %d email(s) from %d job(s)", run_id, sent, len(names))
    return sent


def flush_stale_digests(svc, current_run: str, limit: int = 50, min_age_s: int = 5400) -> int:
    """A run whose workers did not all finish (a failed or never-started job) never triggers its digest. The next run
    sends what the finished workers found, so nothing is lost."""
    from datetime import datetime, timezone
    runs = {}
    for n in svc.store.list("notify/"):
        parts = n.split("/")
        if len(parts) >= 3 and parts[1].startswith("run="):
            runs.setdefault(parts[1][4:], []).append(n)
    sent = 0
    for run_id, names in runs.items():
        if run_id == current_run:
            continue
        try:
            started = datetime.strptime(run_id.split("-")[0], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        if (datetime.now(timezone.utc) - started).total_seconds() < min_age_s:
            continue
        try:
            sent += send_digest(svc, run_id, limit)
        except Exception:  # noqa: BLE001
            log.warning("could not flush the digest of run %s", run_id, exc_info=True)
    return sent


def _notify(svc, ruleset, rules, new, resolved, current, region, rtype, run_id, location, jobs: int = 0, shard: int = 0) -> int:
    by_rule = {r.id: r for r in rules}
    min_rank = SEV_RANK[ruleset.min_severity]
    buckets: dict[str, dict[str, list]] = defaultdict(lambda: {"new": [], "resolved": []})

    try:                                 # findings an admin suppressed do not notify
        today = datetime.now(timezone.utc).date()
        suppressed = {k for k, v in (json.loads(svc.config_store.get(SUPPRESSIONS) or b"{}")).get("items", {}).items()
                      if is_suppressed(v, today)}
    except Exception:  # noqa: BLE001
        suppressed = set()

    def route(f, kind):
        rule = by_rule.get(f["rule_id"])
        if rule is None or f.get("key") in suppressed or rule.notify_mode == "none" or SEV_RANK[f["severity"]] < min_rank:
            return
        topic = ruleset.topic_id(rule, svc.default_topic_id)
        if topic is None:
            log.error("rule %s: notification topic %r is not configured", rule.id, rule.notify_topic)
            return
        buckets[topic][kind].append(f)

    for f in new:
        route(f, "new")
    for f in current.values():           # re-announce open findings for on_every_scan rules
        if f["status"] == "OPEN" and by_rule[f["rule_id"]].notify_mode == "on_every_scan":
            route(f, "new")
    if ruleset.notify_on_resolved:
        for f in resolved:
            route(f, "resolved")

    if jobs:        # part of a run: do not email per job; the last worker to finish sends one digest (send_digest)
        items = [{"topic": t, "kind": k, "findings": v} for t, g in buckets.items() for k, v in g.items() if v]
        if items:   # put_new: a retried worker (state already advanced) must not overwrite what the first attempt found
            svc.store.put_new(f"notify/run={run_id}/region={region}/type={rtype}/shard={shard}.json",
                              json.dumps({"items": items}, default=str, separators=(",", ":")), "application/json")
        return 0

    sent = 0
    for topic, groups in buckets.items():
        for kind, label in (("new", "violation(s)"), ("resolved", "resolved finding(s)")):
            items = groups[kind]
            if not items:
                continue
            title, body = F.format_notification(region, rtype, run_id, label, items,
                                                ruleset.max_per_notification, location)
            try:
                svc.notifier.publish(topic, title, body)
                sent += 1
            except Exception:  # noqa: BLE001
                log.exception("publish to %s failed", topic)
                raise  # let the platform retry the detached invocation (at-least-once delivery)
    return sent
