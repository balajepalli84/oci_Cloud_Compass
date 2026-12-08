"""Built-in plugin: required tags (and optionally their values) on any resource type.

Rule example (one rule, many resource types):
  {"id": "TAG-001", "plugin": "required_tags", "severity": "MEDIUM",
   "resource_types": ["compute_instance", "object_storage_bucket", "block_volume", "compartment"],
   "settings": {
     "required": ["defined:Finance.CostCenter", "freeform:Owner"],
     "allowed_values": {"defined:Finance.CostCenter": ["1001", "1002"]},
     "value_patterns": {"freeform:Owner": "^[a-z.]+@example\\\\.com$"}}}

Tag references are "defined:<Namespace>.<Key>" or "freeform:<Key>". One finding is raised per
failing tag, so fixing one tag resolves exactly that finding.
"""
import re

from guard.plugin_api import Violation, resource_check

TAG_REF = r"^(defined:[^.]+\..+|freeform:.+)$"

SCHEMA = {
    "type": "object",
    "required": ["required"],
    "additionalProperties": False,
    "properties": {
        "required": {"type": "array", "minItems": 1, "items": {"type": "string", "pattern": TAG_REF}},
        "allowed_values": {"type": "object", "propertyNames": {"pattern": TAG_REF},
                           "additionalProperties": {"type": "array", "items": {"type": "string"}}},
        "value_patterns": {"type": "object", "propertyNames": {"pattern": TAG_REF},
                           "additionalProperties": {"type": "string"}},
        "empty_is_missing": {"type": "boolean"},
        "ignore_case": {"type": "boolean"},
    },
}

def _lookup(resource: dict, ref: str):
    kind, _, rest = ref.partition(":")
    if kind == "freeform":
        return (resource.get("freeform_tags") or {}).get(rest)
    ns, _, key = rest.partition(".")
    return ((resource.get("defined_tags") or {}).get(ns) or {}).get(key)


@resource_check("required_tags", resource_types=["*"], settings_schema=SCHEMA)  # "*" = any resource type
def check(resource, ctx):
    """Required tags / allowed values / value patterns."""
    s = ctx.settings
    ic = s.get("ignore_case", False)
    norm = (lambda v: str(v).lower()) if ic else str
    out = []
    for ref in s["required"]:
        val = _lookup(resource, ref)
        if val is None or (s.get("empty_is_missing", True) and str(val).strip() == ""):
            out.append(Violation(f"missing required tag {ref}", check=ref, details={"tag": ref}))
            continue
        allowed = s.get("allowed_values", {}).get(ref)
        if allowed is not None and norm(val) not in [norm(a) for a in allowed]:
            out.append(Violation(f"tag {ref}={val!r} is not one of {allowed}", check=ref,
                                 details={"tag": ref, "value": str(val), "allowed": allowed}))
            continue
        pattern = s.get("value_patterns", {}).get(ref)
        if pattern is not None and not re.search(pattern, str(val), re.IGNORECASE if ic else 0):
            out.append(Violation(f"tag {ref}={val!r} does not match {pattern!r}", check=ref,
                                 details={"tag": ref, "value": str(val), "pattern": pattern}))
    return out
