"""Example scan_check: does the region have enabled Events rules for the event types you care about?

The plugin makes its own API calls, so it can check things no built-in collector covers. It runs once
per region (sharded=False) and sees every in-scope compartment in ctx.compartment_ids.

Rule:
  {"id": "CUS-002", "plugin": "event_rules_coverage", "severity": "MEDIUM",
   "scope": {"regions": ["all"]},
   "settings": {"required_event_types": ["com.oraclecloud.identitycontrolplane.createpolicy",
                                         "com.oraclecloud.identitycontrolplane.updatepolicy"]}}

This is a coarse presence check (any enabled rule in scope whose condition lists the type, with
trailing-* wildcards honoured); tighten it for your needs.
"""
import fnmatch
import json

import oci

from guard.plugin_api import Violation, scan_check

SCHEMA = {
    "type": "object",
    "required": ["required_event_types"],
    "additionalProperties": False,
    "properties": {"required_event_types": {"type": "array", "minItems": 1, "items": {"type": "string"}}},
}


def _patterns(condition) -> list[str]:
    try:
        c = json.loads(condition) if isinstance(condition, str) else condition
    except ValueError:
        return []
    et = (c or {}).get("eventType", [])
    return [et] if isinstance(et, str) else list(et)


@scan_check("event_rules_coverage", scope="regional", sharded=False, settings_schema=SCHEMA)
def scan(ctx):
    events = ctx.client(oci.events.EventsClient)
    patterns = []
    for cid in ctx.compartment_ids:
        for rule in ctx.list_all(events.list_rules, cid):
            if rule.is_enabled and rule.lifecycle_state == "ACTIVE":
                patterns += _patterns(rule.condition)
    for wanted in ctx.settings["required_event_types"]:
        if not any(fnmatch.fnmatch(wanted, p) for p in patterns):
            yield Violation(
                f"no enabled Events rule covers {wanted} in {ctx.region}",
                resource_id=f"{ctx.tenancy_id}#events#{ctx.region}",
                resource_name=f"Events coverage ({ctx.region})",
                compartment_id=ctx.tenancy_id, check=wanted, details={"event_type": wanted})
