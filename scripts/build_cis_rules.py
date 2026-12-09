#!/usr/bin/env python3
"""Rewrite a rules document so its rules are the CIS controls and NIST 800-53 rules (plus any plugin rules the tenant wrote).

  build_cis_rules.py terraform/rules.json [examples/rules.json ...]

Static attribute rules ("violation_when") are dropped: the CIS checks replace them. Rules that call a plugin
outside the CIS set (tags, custom checks) are kept unchanged, as are settings and change_tracking. A CIS rule
already in the file keeps its admin edits (enabled, severity, notify, scope); only its metadata is refreshed.
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "function"))

from guard.cis_rules.catalog import PREFIX, rules  # noqa: E402
from guard.cis_rules.checks import CHECKS  # noqa: E402
from guard.nist_rules import catalog as nist  # noqa: E402
from guard.nist_rules.checks import CHECKS as NIST_CHECKS  # noqa: E402

ADMIN_FIELDS = ("enabled", "severity", "notify", "scope", "settings", "categories")   # categories: admins may add labels


def rebuild(doc: dict) -> dict:
    current = {r["id"]: r for r in doc.get("rules", [])}
    cis = []
    from pathlib import Path
    catalog = Path(__file__).resolve().parents[1] / "function/guard/cis_rules/best_practices.json"
    defaults = rules(CHECKS) + json.loads(catalog.read_text(encoding="utf-8"))
    defaults += json.loads(catalog.with_name("high_risk.json").read_text(encoding="utf-8"))
    defaults += nist.rules(NIST_CHECKS)
    for rule in defaults:
        old = current.get(rule["id"], {})
        merged = {**rule, **{k: old[k] for k in ADMIN_FIELDS if k in old}}
        if "categories" in old:   # keep the admin's labels and add any new framework labels, up to the limit of 12
            merged["categories"] = list(dict.fromkeys([*old["categories"], *rule.get("categories", [])]))[:12]
        if "settings" in old and rule.get("settings"):   # new setting keys get their defaults
            merged["settings"] = {**rule["settings"], **old["settings"]}
        cis.append(merged)
    kept = [r for r in doc.get("rules", []) if r.get("plugin") and not r["id"].startswith((PREFIX, nist.PREFIX))
            and r["id"] not in {rule["id"] for rule in defaults}]
    return {**doc, "rules": cis + kept}


def main(paths: list[str]) -> int:
    for path in paths:
        with open(path, encoding="utf-8") as f:
            doc = rebuild(json.load(f))
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(doc, f, indent=2)          # ASCII-escaped: readable under any locale
            f.write("\n")
        print(f"{path}: {len(doc['rules'])} rules ({len(CHECKS)} CIS, {len(NIST_CHECKS)} NIST)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]) if sys.argv[1:] else (print(__doc__) or 2))
