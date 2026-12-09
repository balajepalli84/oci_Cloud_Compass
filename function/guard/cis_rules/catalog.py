"""CIS OCI Foundations Benchmark v3.1 metadata, and the rules generated from it.

Each control becomes one ordinary rule: id "CIS-<control>", name "CIS <control> <title>", evaluated by the
built-in plugin "cis_<control>" (see checks/). Admins enable, disable and re-rate them like any rule.
"""
from __future__ import annotations

import json
from pathlib import Path

from ..nist_rules import catalog as nist_catalog

BENCHMARK = "CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1"
CATALOG: dict[str, dict] = json.loads((Path(__file__).with_name("catalog.json")).read_text(encoding="utf-8"))
PREFIX = "CIS-"

# Default severities by impact (unchanged from the previous CIS runner). The benchmark level is separate.
CRITICAL = {"1.2", "1.3", "1.7", "1.12", "5.1.1"}
HIGH = {"1.4", "1.8", "1.9", "1.10", "1.11", "1.14", "1.15", "1.16", "2.1", "2.2", "2.3", "2.4", "2.5", "2.6",
        "2.7", "2.8", "3.1", "4.14"}
LOW = {"1.13", "4.1", "6.1"}


def rule_id(control: str) -> str:
    return PREFIX + control


def plugin_name(control: str) -> str:
    return "cis_" + control.replace(".", "_")


def control_of(rule: str) -> str | None:
    code = rule[len(PREFIX):] if isinstance(rule, str) and rule.startswith(PREFIX) else None
    return code if code in CATALOG else None


def info(rule: str) -> dict | None:
    """{control, level, section, title} for a CIS rule id, else None."""
    code = control_of(rule)
    if code is None:
        return None
    entry = CATALOG[code]
    return {"control": code, "level": int(entry["level"]), "section": entry.get("section"), "title": entry["name"]}


def label(rule: str) -> str | None:
    meta = info(rule)
    return f"CIS {meta['control']} · L{meta['level']}" if meta else None


def default_severity(control: str) -> str:
    return "CRITICAL" if control in CRITICAL else "HIGH" if control in HIGH else "LOW" if control in LOW else "MEDIUM"


def _order(control: str):
    return tuple(int(part) for part in control.split("."))


def rules(checks: dict[str, str | None]) -> list[dict]:
    """Rule definitions for every control with a check. `checks` maps control -> resource type (None for a
    tenancy or regional scan check)."""
    out = []
    for code in sorted(checks, key=_order):
        entry = CATALOG[code]
        mapped = nist_catalog.cis_mapping(code)       # NIST 800-53 controls and MITRE techniques (nist_rules/frameworks.json)
        rule = {"id": rule_id(code), "name": f"CIS {code} {entry['name']}"[:200],
                "description": entry.get("description", ""), "severity": default_severity(code), "enabled": True,
                "remediation": entry.get("remediation") or entry["preventive_control"],
                "preventive_control": entry["preventive_control"], "plugin": plugin_name(code),
                "categories": ["CIS", f"CIS L{entry['level']}", "NIST 800-53",
                               *nist_catalog.categories(mapped["nist"], [], mapped["mitre"], "CIS")[1:]][:12],
                "references": [f"{BENCHMARK}, recommendation {code} (Level {entry['level']})",
                               *nist_catalog.references(mapped["nist"], [], mapped["mitre"])]}
        if checks[code]:
            rule["resource_type"] = checks[code]
        out.append(rule)
    return out
