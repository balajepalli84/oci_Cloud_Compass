"""Read-only tests against recorded inventory and scan output."""
from concurrent.futures import ThreadPoolExecutor
import json
import re

from jsonschema import Draft202012Validator

from . import findings, plugins, status
from .collectors import REGISTRY
from .compartments import CompartmentTree
from .conditions import evaluate
from .finding_state import SUPPRESSIONS, is_suppressed
from .findings import format_notification
from .plugin_api import PluginContext, RESOURCE_CHECKS
from .ruleset import ConfigError, RuleSet, SEV_RANK

MAX_FILES = 24
MAX_RESOURCES = 3000
_LABEL_FIELDS = {"name", "description", "severity", "notify", "enabled", "remediation", "references", "categories", "categories_provisional", "preventive_control"}


def _matching_fields(rule):
    return {key: value for key, value in rule.items() if key not in _LABEL_FIELDS}


def _read(names, get):
    with ThreadPoolExecutor(max_workers=8) as pool:
        yield from pool.map(get, names[:MAX_FILES])


def _inventory(svc, rules, rs, tree, region, run_id):
    work = {}
    for rule in rules:
        prefix = f"config/region={region}/type={rule.resource_type}/comp="
        scope, _ = rs.scope(rule, tree)
        for key in svc.store.list(prefix):
            if key.removeprefix(prefix).removesuffix(".json") in scope:
                work[key] = rule
    names = sorted(work)
    checked, updated = 0, []
    matches = {}
    for key, snapshot in zip(names, _read(names, svc.store.get_json)):
        if not snapshot:
            continue
        if snapshot.get("updated"):
            updated.append(snapshot["updated"])
        rule = work[key]
        context = PluginContext(svc.ctx, region, tree, rule.id, rule.settings) if rule.plugin else None
        for entry in snapshot.get("items", {}).values():
            resource = entry.get("item")
            if not resource or not resource.get("id"):
                continue
            if checked >= MAX_RESOURCES:
                return checked, list(matches.values()), True, max(updated, default=None)
            checked += 1
            if context:
                for violation in plugins.run_resource_check(RESOURCE_CHECKS[rule.plugin], resource, context):
                    f = findings.build_plugin_finding(rule, violation, run_id, region, resource, tree.root_id, tree)
                    matches[f["key"]] = f
            elif rule.violated(evaluate(rule.condition, resource) if rule.condition else None):
                f = findings.build_finding(rule, resource, run_id)
                matches[f["key"]] = f
    return checked, list(matches.values()), len(names) > MAX_FILES, max(updated, default=None)


def _recorded(svc, candidate, source_doc, rules, region, run_id):
    saved = next((rule for rule in source_doc.get("rules", []) if rule.get("id") == candidate["id"]), None)
    if not saved or _matching_fields(saved) != _matching_fields(candidate):
        return None
    partition = f"dt={run_id[:4]}-{run_id[4:6]}-{run_id[6:8]}/run={run_id}/region={region}"
    keys = sorted(key for rule in rules for key in svc.store.list(f"summaries/{partition}/type={rule.resource_type}/")
                  if key.endswith(".json"))
    checked = 0
    results = []
    for key, summary in zip(keys, _read(keys, svc.store.get_json)):
        stats = ((summary or {}).get("rules") or {}).get(candidate["id"])
        if stats is not None:
            checked += stats.get("evaluated", 0)
            if stats.get("non_compliant", 0):
                results.append(key.replace("summaries/", "findings/", 1) + "l")
    if not checked:
        return None
    rows = {}
    for raw in _read(results, svc.store.get):
        for line in (raw or b"").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("rule_id") == candidate["id"] and row.get("status") != "RESOLVED" and row.get("key"):
                rows[row["key"]] = {**row, "severity": candidate.get("severity", "MEDIUM"),
                                    "rule_name": candidate.get("name") or candidate["id"]}
    return checked, list(rows.values()), len(keys) > MAX_FILES


def preview_rule(svc, doc, payload):
    candidate = payload.get("rule") if isinstance(payload, dict) else None
    if not isinstance(candidate, dict):
        raise ValueError("Choose a rule to test.")
    try:
        rs = RuleSet.from_dict({"version": (doc or {}).get("version", "1.0"),
                                "settings": (doc or {}).get("settings", {}), "rules": [candidate]}, known_types=set(REGISTRY))
    except ConfigError as e:
        raise ValueError("; ".join(e.errors[:3])) from e
    rule = rs.rules[0]
    region = str(payload.get("region") or "").strip() or (
        svc.ctx.default_region if "all" in rule.regions else rule.regions[0])
    if not re.fullmatch(r"[a-z][a-z0-9-]+-[0-9]+", region) or not rs.applies_to_region(rule, region):
        raise ValueError("Choose a region within this rule's scope.")
    full = svc.store.get_json(status.LAST_FULL) or {}
    run_id = full.get("run_id")
    if not run_id:
        raise ValueError("Run a full scan to capture inventory before testing this rule.")
    rtype = rule.resource_type if len(rs.rules) == 1 else "multiple resource types"
    checked, timestamp = None, full.get("started_at")
    if rule.plugin and rule.plugin != "required_tags":
        recorded = _recorded(svc, candidate, svc.store.get_json(f"runs/{run_id}/config.json") or {}, rs.rules, region, run_id)
        if recorded is None:
            return {"region": region, "matches": None, "message": "A recorded scan of these function settings is needed to estimate matches."}
        checked, matches, limited = recorded
        source = "Recorded findings from the last full scan"
    else:
        if rule.plugin == "required_tags":
            plugins.load_all()
            spec = RESOURCE_CHECKS.get(rule.plugin)
            if spec is None:
                raise ValueError("The required tags check could not be loaded.")
            problem = next(Draft202012Validator(spec.settings_schema or {}).iter_errors(rule.settings), None)
            if problem:
                raise ValueError(f"Tag rule settings: {problem.message[:200]}")
        compartments = svc.store.get_json(f"runs/{run_id}/compartments.json")
        if not compartments:
            raise ValueError("No compartment inventory is available from the last scan.")
        tree = CompartmentTree.from_list(compartments, svc.ctx.tenancy_id)
        checked, matches, limited, timestamp = _inventory(svc, rs.rules, rs, tree, region, run_id)
        source = "Saved inventory in the selected region"
        if not checked:
            return {"region": region, "matches": None, "message": "No saved inventory was found for this rule in the selected region."}
    can_notify = rule.notify_mode != "none" and rs.topic_id(rule, getattr(svc, "default_topic_id", "")) is not None
    exceptions = (svc.config_store.get_json(SUPPRESSIONS) or {}).get("items", {})
    eligible = [f for f in matches if can_notify and SEV_RANK[f["severity"]] >= SEV_RANK[rs.min_severity]
                and (f["key"] not in exceptions or not is_suppressed(exceptions[f["key"]]))]
    sample = None
    if eligible:
        subject, message = format_notification(region, rtype, run_id, "violation(s)", eligible, 3, "Preview only")
        sample = {"subject": subject, "body": message}
    return {"region": region, "checked": checked, "matches": len(matches), "eligible": len(eligible), "limited": limited,
            "source": source, "timestamp": timestamp, "notify_mode": rule.notify_mode, "notification": sample,
            "samples": [{k: f.get(k) for k in ("resource_id", "resource_name", "compartment_path", "message")} for f in matches[:6]]}
