"""NIST SP 800-53 Rev. 5 rule metadata, and the Compass rules generated from it.

Each catalog entry becomes one ordinary rule: id "NIST-<key>", evaluated by the built-in plugin "nist_<key>"
(see checks/). Categories carry the NIST controls, related CIS recommendations and MITRE ATT&CK techniques so
findings can be filtered by any of the three; references spell them out.
"""
from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).parent
CATALOG: dict[str, dict] = json.loads((HERE / "catalog.json").read_text(encoding="utf-8"))
FRAMEWORKS: dict[str, dict] = json.loads((HERE / "frameworks.json").read_text(encoding="utf-8"))
STANDARD = "NIST SP 800-53 Rev. 5"
CIS_BENCHMARK = "CIS OCI Foundations Benchmark v3.1"
ATTACK = "MITRE ATT&CK (Enterprise, IaaS)"
PREFIX = "NIST-"
MAX_CATEGORIES = 12
SEVERITIES = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}


def rule_id(key: str) -> str:
    return PREFIX + key


def plugin_name(key: str) -> str:
    return "nist_" + key.lower().replace("-", "_").replace(".", "_")


def _order(key: str):
    family, rest = key.split("-", 1)
    return (family, *(int(p) for p in rest.split(".")))


def categories(nist: list[str], cis: list[str], mitre: list[str], first: str) -> list[str]:
    """Filterable labels: the pack label, base NIST controls, MITRE techniques, then related CIS, capped at 12."""
    out = [first]
    for label in [f"NIST {c.split('(')[0]}" for c in nist] + [f"MITRE {t}" for t in mitre] + [f"CIS {c}" for c in cis]:
        if label not in out:
            out.append(label)
    return out[:MAX_CATEGORIES]


def references(nist: list[str], cis: list[str], mitre: list[str], mitigations: list[str] = ()) -> list[str]:
    names = FRAMEWORKS
    out = [f"{STANDARD} {c} {names['nist'].get(c, '')}".rstrip() for c in nist]
    out += [f"{CIS_BENCHMARK} recommendation {c}" for c in cis]
    out += [f"{ATTACK} {t} {names['mitre'].get(t, '')}".rstrip() for t in mitre]
    out += [f"{ATTACK} mitigation {m} {names['mitigations'].get(m, '')}".rstrip() for m in mitigations]
    return out


def validate() -> list[str]:
    """Catalog problems (unknown control, technique or mitigation ids, missing fields, bad severity)."""
    errs = []
    for key, e in CATALOG.items():
        for field in ("title", "nist", "severity", "description", "rule", "remediation"):
            if not e.get(field):
                errs.append(f"{key}: missing {field}")
        if e.get("severity") not in SEVERITIES:
            errs.append(f"{key}: severity {e.get('severity')!r}")
        errs += [f"{key}: unknown NIST control {c}" for c in e.get("nist", []) if c not in FRAMEWORKS["nist"]]
        errs += [f"{key}: unknown technique {t}" for t in e.get("mitre", []) if t not in FRAMEWORKS["mitre"]]
        errs += [f"{key}: unknown mitigation {m}" for m in e.get("mitigations", []) if m not in FRAMEWORKS["mitigations"]]
    for code, m in FRAMEWORKS["cis_crosswalk"].items():
        errs += [f"CIS {code}: unknown NIST control {c}" for c in m["nist"] if c not in FRAMEWORKS["nist"]]
        errs += [f"CIS {code}: unknown technique {t}" for t in m["mitre"] if t not in FRAMEWORKS["mitre"]]
    return errs


def rules(checks: dict[str, tuple[str, ...] | None]) -> list[dict]:
    """Rule definitions for every catalog entry with a check."""
    out = []
    for key in sorted(checks, key=_order):
        e = CATALOG[key]
        nist, cis, mitre = e["nist"], e.get("cis", []), e.get("mitre", [])
        rule = {"id": rule_id(key), "name": f"NIST {key} {e['title']}"[:200],
                "description": f"{e['description']}\n\nRule: {e['rule']}", "severity": e["severity"], "enabled": True,
                "remediation": e["remediation"], "plugin": plugin_name(key),
                "categories": categories(nist, cis, mitre, "NIST 800-53"),
                "references": references(nist, cis, mitre, e.get("mitigations", []))}
        if e.get("preventive_control"):
            rule["preventive_control"] = e["preventive_control"][:500]
        if e.get("settings"):
            rule["settings"] = dict(e["settings"])
        types = checks[key]
        if types and len(types) == 1:
            rule["resource_type"] = types[0]
        elif types:
            rule["resource_types"] = list(types)
        out.append(rule)
    return out


def cis_mapping(control: str) -> dict:
    """{nist: [...], mitre: [...]} for a CIS recommendation (empty lists when unmapped)."""
    return FRAMEWORKS["cis_crosswalk"].get(control, {"nist": [], "mitre": []})
