from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
from guard.findings import build_plugin_finding
from guard.v3_reader import to_current


def test_tag_002_uses_search_metadata_and_skips_terminal_resources():
    spec = spec_from_file_location("tag_example", Path(__file__).parents[1] / "examples/tag_002.py")
    example = module_from_spec(spec)
    spec.loader.exec_module(example)
    def resource(state, location="c"):
        return SimpleNamespace(identifier="ocid-"+str(state), compartment_id=location, lifecycle_state=state,
                               resource_type="Instance", defined_tags={}, freeform_tags={}, display_name="vm")
    resources = [resource(state) for state in ["RUNNING","STOPPED","DELETED","terminated",None]]
    resources.append(resource("RUNNING","other"))
    ctx = SimpleNamespace(region="region", compartment_ids=["c"], client=lambda _: SimpleNamespace(search_resources=None),
                          list_all=lambda *args, **kwargs: resources)
    violations = list(example.check_resources(ctx))
    assert [v.details["lifecycle_state"] for v in violations] == ["RUNNING","STOPPED",None]
    rule = SimpleNamespace(id="TAG-002", name="Tag", resource_type="plugin:tag_002", severity="MEDIUM",
                           plugin="tag_002", description="",remediation="")
    finding = build_plugin_finding(rule, violations[0], "run", "region", None, "tenancy", SimpleNamespace(by_id={}))
    assert finding["resource_type"]=="Instance" and finding["resource"]["lifecycle_state"]=="RUNNING"
    legacy = dict(fkey=finding["key"],rule_id=rule.id,rtype=rule.resource_type,severity="MEDIUM",status="OPEN",
                  summary={"details":violations[0].details})
    row = to_current(legacy)
    assert row["metadata"]["resource_type"]=="Instance" and row["state"]=="RUNNING"

