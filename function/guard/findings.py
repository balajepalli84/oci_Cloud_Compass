"""Findings: construction, state diffing (new / open / resolved) and notification text."""
from __future__ import annotations

import json
import os
from urllib.parse import quote
from datetime import datetime, timezone

from .collectors.base import TERMINAL_STATES
from .ruleset import SEV_RANK, Rule

MAX_SNAPSHOT_BYTES = 12000


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def finding_key(rule_id: str, resource_id: str, check: str | None = None) -> str:
    return f"{rule_id}|{resource_id}" + (f"|{check}" if check else "")


def snapshot(resource: dict) -> dict:
    """The evaluated resource, trimmed so a single finding stays small."""
    if len(json.dumps(resource, default=str)) <= MAX_SNAPSHOT_BYTES:
        return resource
    core = {k: v for k, v in resource.items() if not isinstance(v, (list, dict)) or k in ("freeform_tags",)}
    core["_truncated"] = True
    return core


def build_finding(rule: Rule, resource: dict, run_id: str) -> dict:
    return {
        "key": finding_key(rule.id, resource["id"]),
        "rule_id": rule.id, "rule_name": rule.name, "severity": rule.severity,
        "resource_type": rule.resource_type, "resource_id": resource["id"],
        "resource_name": resource.get("name"), "region": resource.get("region"),
        "compartment_id": resource.get("compartment_id"),
        "compartment_path": resource.get("compartment_path"),
        "message": f"{rule.name}: {resource.get('name') or resource['id']}",
        "remediation": rule.remediation, "description": rule.description, "run_id": run_id,
        "resource": snapshot(resource),
    }


def build_plugin_finding(rule: Rule, v, run_id: str, region: str, resource: dict | None,
                         tenancy_id: str, tree) -> dict:
    """Finding from a plugin Violation; missing fields default from the checked resource."""
    res = resource or {}
    rid = v.resource_id or res.get("id") or v.compartment_id or tenancy_id
    comp = v.compartment_id or res.get("compartment_id") or tenancy_id
    c = tree.by_id.get(comp)
    name = v.resource_name or res.get("name")
    details = v.details if isinstance(v.details, dict) else {}
    search_type = details.get("resource_type") if resource is None else None
    resource_type = search_type if isinstance(search_type, str) and search_type.strip() else rule.resource_type
    snapshot_data = snapshot(resource) if resource else {"id": rid, "name": name, "details": v.details}
    if resource is None and isinstance(details.get("lifecycle_state"), str):
        snapshot_data["lifecycle_state"] = details["lifecycle_state"]
    sev = (v.severity or rule.severity).upper()
    return {
        "key": finding_key(rule.id, rid, v.check),
        "rule_id": rule.id, "rule_name": rule.name, "severity": sev,
        "resource_type": resource_type, "resource_id": rid, "resource_name": name,
        "region": region, "compartment_id": comp, "compartment_path": c.path if c else None,
        "message": v.message, "check": v.check, "plugin": rule.plugin, "details": v.details,
        "remediation": rule.remediation, "description": rule.description, "run_id": run_id,
        "resource": snapshot_data,
    }


def deletion_update(old, deletions, vault_deletions, checked):
    """Only an exact, in-scope terminal observation can close a finding."""
    data = deletions.get((old.get("compartment_id"), old.get("resource_id")))
    if not data:
        vault = vault_deletions.get(old.get("vault_id"))
        if not vault:
            return None
        # A vault transition blocks key inspection. Never assert the key itself is deleted.
        return {"status": "NOT_CHECKED", "observed_at": checked,
                "scan_evidence": {"result": "vault_deletion", "vault": vault},
                "message": f"Vault {vault['lifecycle_state']}. Key status unconfirmed. {old.get('message') or ''}"}
    state = data["lifecycle_state"]
    update = {"resource": data, "checked_at": checked}
    if state in TERMINAL_STATES:
        return {**update, "status": "RESOLVED", "resolved_at": checked,
                "resolution_evidence": {"result": "resource_deleted", "configuration": data}}
    result = {"FAILED_DELETION": "deletion_failed", "CANCELLING_DELETION": "deletion_cancelling"}.get(
        state, "pending_deletion")
    return {**update, "status": "ERROR" if result == "deletion_failed" else "NOT_CHECKED",
            "observed_at": checked, "scan_evidence": {"result": result, "configuration": data}}


def diff(current: dict[str, dict], prev_open: dict[str, dict], active_rule_ids: set[str],
         errored_compartments: set[str], now: str, errored_rules: set[tuple[str, str | None]] = frozenset(),
         unconfirmed_keys: set[str] = frozenset()) -> tuple[list[dict], list[dict], dict[str, dict]]:
    """Return (new, resolved, next_open_state).

    Entries for compartments that failed to scan are carried forward untouched so a transient
    API error never produces a false "resolved". Entries of rules that did not run (deleted, disabled, or skipped for
    any reason) are carried forward untouched: a finding is resolved only when a scan actually checked it and it is gone.
    """
    new, resolved = [], []
    next_open: dict[str, dict] = {}
    for key, f in current.items():
        old = prev_open.get(key)
        f["first_seen"] = old["first_seen"] if old else now
        f["status"] = "OPEN" if old else "NEW"
        if not old:
            new.append(f)
        next_open[key] = {k: f.get(k) for k in (
            "rule_id", "resource_id", "resource_name", "severity", "region", "resource_type",
            "compartment_id", "compartment_path", "first_seen", "rule_name", "message", "check")}
        if f.get("resource_type") == "kms_key" and (f.get("resource") or {}).get("vault_id"):
            next_open[key]["vault_id"] = f["resource"]["vault_id"]
    for key, old in prev_open.items():
        if key in current:
            continue
        if old.get("rule_id") not in active_rule_ids:
            next_open[key] = old            # the rule did not run this time: not evidence that the issue is fixed
            continue
        if (key in unconfirmed_keys or old.get("compartment_id") in errored_compartments
                or (old.get("rule_id"), old.get("compartment_id")) in errored_rules
                or (old.get("rule_id"), None) in errored_rules):
            next_open[key] = old
            continue
        resolved.append({**old, "key": key, "status": "RESOLVED", "resolved_at": now})
    return new, resolved, next_open


def rule_tag(ids) -> str:
    """'NET-001' / 'NET-001, NET-002' / 'NET-001, NET-002, STO-004 +2 more' for the subject line."""
    ids = sorted({i for i in ids if i})
    return ", ".join(ids[:3]) + (f" +{len(ids) - 3} more" if len(ids) > 3 else "")


def portal_link(kind: str, key: str) -> str:
    portal = os.getenv("COMPASS_VIEWER_URL", "").rstrip("/")
    return f"{portal}/#{kind}={quote(key, safe='')}" if portal and key else ""


def format_notification(region: str, rtype: str, run_id: str, title_prefix: str,
                        findings: list[dict], limit: int, location: str) -> tuple[str, str]:
    worst = max(findings, key=lambda f: SEV_RANK[f["severity"]])["severity"]
    title = f"[{worst}] OCI Config Guard {rule_tag(f['rule_id'] for f in findings)}: {len(findings)} {title_prefix} ({region}/{rtype})"
    lines = [f"OCI Config Guard - {len(findings)} {title_prefix}",
             f"Region: {region} | Resource type: {rtype} | Run: {run_id}", ""]
    ordered = sorted(findings, key=lambda f: (-SEV_RANK[f["severity"]], f["rule_id"], f.get("resource_name") or ""))
    explained: set[str] = set()                     # explain each rule once per email, not once per finding
    for f in ordered[:limit]:
        lines.append(f"[{f['severity']}] {f['rule_id']} - {f['rule_name']}")
        lines.append(f"  resource:    {f.get('resource_name')} ({f['resource_id']})")
        if link := portal_link("finding", f.get("key")):
            lines.append(f"  Open finding: {link}")
        if f.get("message") and f.get("plugin"):
            lines.append(f"  finding:     {f['message']}")
        lines.append(f"  compartment: {f.get('compartment_path')}")
        if f.get("region") and f["region"] != region:                  # a digest spans regions
            lines.append(f"  region:      {f['region']}")
        if f.get("description") and f.get("status") != "RESOLVED" and f["rule_id"] not in explained:
            explained.add(f["rule_id"])
            lines.append(f"  what it means: {f['description']}")
        if f.get("remediation") and f.get("status") != "RESOLVED":
            lines.append(f"  remediation: {f['remediation']}")
        lines.append("")
    if len(ordered) > limit:
        lines.append(f"... and {len(ordered) - limit} more. Full results: {location}")
    else:
        lines.append(f"Full results: {location}")
    return title, "\n".join(lines)
