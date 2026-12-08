"""Re-evaluate open resource findings using current OCI configuration after an Audit mutation."""
import json
import time

from . import findings, plugins
from .collectors import REGISTRY
from .conditions import evaluate
from .current_findings import record_batch
from .db import keys
from .plugin_api import PluginContext, RESOURCE_CHECKS
from .worker import run_partition


def recheck(svc, ruleset, tree, resource_id, region, run_id, deadline, inventory=None, compartment_hint=None):
    sink = svc.v3
    repo = sink.repos.findings
    prior = repo.db.query(f"SELECT * FROM {repo.table} t WHERE t.tid = $tid AND t.rkey = $rid AND t.status = $status",
                          {"tid": sink.tid, "rid": keys.rkey(resource_id), "status": "OPEN"})
    grouped = {}
    for row in prior:
        if row["summary"].get("resource_id") == resource_id and row.get("region") == region:
            grouped.setdefault(row["rtype"], []).append(row)
    observations = []
    for kind, rows in grouped.items():
        if kind not in REGISTRY:
            continue
        old = {row["rule_id"]: row for row in rows}
        rules = [rule for rule in ruleset.rules_for(kind, region) if rule.id in old]
        if not rules:
            continue
        compartment = compartment_hint or rows[0]["summary"].get("compartment_id")
        if compartment not in tree.by_id:
            continue
        collector = REGISTRY[kind](svc.ctx, region, tree, prune=False)
        if time.time() >= deadline:
            raise TimeoutError("Audit finding recheck deadline reached")
        # Use the same collector and error information as the full scan. Missing or
        # partially readable configuration can never establish that a finding passed.
        cache_key = (kind, region, compartment)
        if inventory is None:
            inventory = {}
        if cache_key not in inventory:
            resources, errors = collector.collect([compartment], deadline=deadline)
            inventory[cache_key] = ({r["id"]: r for r in resources}, errors)
        resources, errors = inventory[cache_key]
        if any(error.get("resource_id") in (None, resource_id) or error.get("incomplete_compartment") for error in errors):
            raise RuntimeError(f"Incomplete {kind} collection for Audit finding recheck")
        resource = resources.get(resource_id)
        if not resource:
            continue
        for rule in rules:
            if resource["compartment_id"] not in ruleset.scope(rule, tree)[0]:
                continue
            if rule.plugin:
                ctx = PluginContext(svc.ctx, region, tree, rule.id, rule.settings, deadline=deadline)
                found = plugins.run_resource_check(RESOURCE_CHECKS[rule.plugin], resource, ctx)
                current = [findings.build_plugin_finding(rule, v, run_id, region, resource, svc.ctx.tenancy_id, tree)
                           for v in found]
            else:
                current = ([findings.build_finding(rule, resource, run_id)]
                           if rule.violated(evaluate(rule.condition, resource)) else [])
            checked = findings.now_iso()
            by_key = {f["key"]: f for f in current}
            for row in rows:
                if row["rule_id"] != rule.id:
                    continue
                key = row["fkey"]
                finding = by_key.get(key)
                if finding is None:
                    finding = {**row["summary"], "key": key, "rule_id": rule.id, "check": row.get("rule_check"),
                               "severity": row["severity"], "message": row["message"], "status": "RESOLVED",
                               "resolved_at": checked, "resolution_evidence": {"result": "no_matching_violation",
                                                                              "configuration": resource}}
                else:
                    finding["status"] = "OPEN"
                observations.append({**finding, "checked_at": checked, "run_id": run_id,
                                     "first_seen": keys.from_ms(row["first_seen"])})
    if observations:
        source = f"findings/{run_partition(run_id)}/run={run_id}/resource={keys.rkey(resource_id)}.jsonl"
        body = "".join(json.dumps(row, default=str) + "\n" for row in observations)
        if svc.archive:
            svc.archive.save(source, body)
        svc.store.put(source, body, "application/x-ndjson")
        if hasattr(svc.store, "merge_finding"):
            record_batch(svc.store, source, observations)
        sink.scan(tree, [], observations, run_id, source)
    return len(observations)
