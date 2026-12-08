import json
import os

import pytest

from guard.collectors import REGISTRY
from guard.compartments import Compartment, CompartmentTree
from guard.ruleset import ConfigError, RuleSet, validate

EXAMPLE = os.path.join(os.path.dirname(__file__), "..", "examples", "rules.json")
ROOT = "ocid1.tenancy.oc1..root"
STATIC_RULE = {"id": "STO-001", "name": "Public bucket", "resource_type": "object_storage_bucket", "severity": "HIGH",
               "violation_when": {"attr": "public_access_type", "op": "ne", "value": "NoPublicAccess"}}


def tree():
    def c(i, n, p, path, d):
        return Compartment(f"ocid1.compartment.oc1..{i}", n, p, path, d)
    items = [Compartment(ROOT, "(root)", None, "/", 0),
             c("prod", "prod", ROOT, "/prod", 1), c("dmz", "dmz", "ocid1.compartment.oc1..prod", "/prod/dmz", 2),
             c("web", "web", "ocid1.compartment.oc1..prod", "/prod/web", 2),
             c("dev", "dev", ROOT, "/dev", 1)]
    return CompartmentTree(items, ROOT)


def test_example_is_valid():
    doc = json.load(open(EXAMPLE))
    assert validate(doc, set(REGISTRY)) == []
    RuleSet.from_dict(doc, set(REGISTRY))


@pytest.mark.parametrize("mutate,needle", [
    (lambda d: d["rules"][0].update(resource_type="nope"), "unknown resource_type"),
    (lambda d: d["rules"].append(dict(d["rules"][0])), "duplicate rule id"),
    (lambda d: d["rules"][0].update(compliant_when={"attr": "a", "op": "exists"}), "mutually exclusive"),
    (lambda d: d["rules"][0].update(violation_when={"attr": "a", "op": "bogus"}), "bogus"),
    (lambda d: d["rules"][0].update(violation_when={"attr": "a", "op": "eq"}), "requires 'value'"),
    (lambda d: d["rules"][0].update(violation_when={"attr": "a", "op": "any_match"}), "requires 'where'"),
    (lambda d: d["rules"][0].update(violation_when={"attr": "a", "op": "matches", "value": "("}), "invalid regex"),
    (lambda d: d["rules"][0].update(severity="URGENT"), "URGENT"),
])
def test_invalid_documents(mutate, needle):
    doc = json.load(open(EXAMPLE))
    doc["rules"].insert(0, dict(STATIC_RULE))     # the shipped rules are CIS plugins; mutate a declarative rule
    mutate(doc)
    errors = validate(doc, set(REGISTRY))
    assert errors and any(needle in e for e in errors), errors


def test_bad_json():
    with pytest.raises(ConfigError):
        RuleSet.from_json("{not json")


def test_scope_resolution():
    t = tree()
    ids, bad = t.resolve_scope(["prod"], ["prod/dmz"])
    assert ids == {"ocid1.compartment.oc1..prod", "ocid1.compartment.oc1..web"} and not bad
    ids, _ = t.resolve_scope([], ["dev"])
    assert "ocid1.compartment.oc1..dev" not in ids and ROOT in ids
    ids, bad = t.resolve_scope(["/Prod/Web"], [])          # case-insensitive paths, leading slash ok
    assert ids == {"ocid1.compartment.oc1..web"}
    ids, bad = t.resolve_scope(["does/not/exist"], [])     # never widens to "everything"
    assert ids == set() and bad == ["does/not/exist"]
    ids, _ = t.resolve_scope(["prod"], [], include_subtree=False)
    assert ids == {"ocid1.compartment.oc1..prod"}
    ids, _ = t.resolve_scope([], ["/"], exclude_subtree=False)
    assert ROOT not in ids and len(ids) == 4
