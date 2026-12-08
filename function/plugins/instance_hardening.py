"""Example resource_check: several hardening checks on a compute instance in ONE function.

Each failing check becomes its own finding (distinct `check`), so fixing one resolves just that one.

Rule:
  {"id": "CUS-001", "plugin": "instance_hardening", "resource_type": "compute_instance", "severity": "HIGH",
   "settings": {"require_imds_v2": true, "require_in_transit_encryption": true,
                "forbid_public_ip_without_nsg": true, "allowed_shape_regex": "^VM\\\\.Standard\\\\.E[45]"}}
"""
import re

from guard.plugin_api import Violation, resource_check

SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "require_imds_v2": {"type": "boolean"},
        "require_in_transit_encryption": {"type": "boolean"},
        "forbid_public_ip_without_nsg": {"type": "boolean"},
        "allowed_shape_regex": {"type": "string"},
    },
}


@resource_check("instance_hardening", resource_types=["compute_instance"], settings_schema=SCHEMA)
def check(instance, ctx):
    s = ctx.settings
    out = []
    if s.get("require_imds_v2", True) and instance.get("legacy_imds_endpoints_disabled") is False:
        out.append(Violation("legacy IMDSv1 endpoints are enabled", check="imds_v2"))
    if s.get("require_in_transit_encryption", True) and instance.get("is_pv_encryption_in_transit_enabled") is False:
        out.append(Violation("paravirtualized in-transit encryption is disabled", check="in_transit_encryption"))
    if s.get("forbid_public_ip_without_nsg", True) and instance.get("has_public_ip") and not instance.get("nsg_ids"):
        out.append(Violation("has a public IP but no network security group", check="public_ip_without_nsg",
                             severity="CRITICAL", details={"public_ips": instance.get("public_ips")}))
    pattern = s.get("allowed_shape_regex")
    if pattern and not re.search(pattern, instance.get("shape") or ""):
        out.append(Violation(f"shape {instance.get('shape')} is not allowed", check="shape",
                             details={"pattern": pattern}))
    return out
