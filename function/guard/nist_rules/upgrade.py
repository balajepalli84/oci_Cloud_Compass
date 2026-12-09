"""Install the built-in NIST pack without replacing tenant-owned configuration."""
import json

from .catalog import MAX_CATEGORIES, rules
from .checks import CHECKS
from ..cis_rules.catalog import rules as cis_rules
from ..cis_rules.checks import CHECKS as CIS_CHECKS


def merge(doc):
    defaults = {r["id"]: r for r in cis_rules(CIS_CHECKS)}
    existing = {r["id"] for r in doc["rules"]}
    result = []
    for rule in doc["rules"]:
        default = defaults.get(rule["id"])
        if default and default["plugin"] == rule.get("plugin"):
            categories = list(dict.fromkeys([*rule.get("categories", []), *default["categories"]]))
            refs = list(dict.fromkeys([*rule.get("references", []), *default["references"]]))
            rule = {**rule, "categories": categories[:MAX_CATEGORIES], "references": refs}
        result.append(rule)
    result.extend(r for r in rules(CHECKS) if r["id"] not in existing)
    return {**doc, "rules": result}


def install(store, name="rules.json"):
    for _ in range(5):
        raw, version = store.get_with_etag(name)
        current = json.loads(raw)
        updated = merge(current)
        if updated == current:
            return
        if store.put_if_match(name, json.dumps(updated), version):
            return
    raise RuntimeError("Rules changed concurrently while installing the NIST pack. Retry the update.")
