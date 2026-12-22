from types import SimpleNamespace as Row
from unittest.mock import Mock
from guard.dependencies import _project, _read
from guard import admin


def test_admin_read_only():
    for method, headers in [("POST", {"x-compass-role":"administrator"}), ("GET", {})]:
        assert admin.serve(None, method, "/admin/api/admin/dependencies", headers)[0] == 403


def test_explicit_edges():
    instance = "ocid1.instance.oc1.iad.example"
    data = _project({"list_instances":[Row(id=instance,display_name="VM")],
                     "list_vnic_attachments":[Row(instance_id=instance,lifecycle_state="ATTACHED",subnet_id="sub")]})
    assert data["nodes"][0]["uses"] == ["sub"]
    assert data["nodes"][1]["type"] == "Referenced resource"


def test_incomplete_inventory_is_visible():
    client=Mock()
    client.list_instances.return_value=Row(data=[1],next_page="more")
    rows, warning=_read(("compute","list_instances","Compute",()),{"compute":client},"scope")
    assert len(rows)==3 and "limited" in warning

def test_missing_inventory_is_not_empty_or_ten_duplicate_warnings():
    from guard.dependencies import _combine, SOURCES
    result = _combine({"warnings":[s[2]+" incomplete (OCI 404)." for s in SOURCES],"nodes":[]},None,"region","scope")
    assert result["source"] == "unavailable"
    assert len(result["warnings"]) == 1


def test_fallback_honors_scope_and_redacts_unrelated_fields():
    from guard.dependencies import _combine, resource_snapshot, SOURCES
    repo = Mock()
    subnet = "ocid1.subnet.oc1.iad.example"
    row = dict(ocid=subnet,region="us-ashburn-1",compartment_id="comp",rtype="subnet",
               config={"vcn_id":"ocid1.vcn.oc1.iad.abc","metadata":{"private":"excluded"}})
    repo.get.return_value = row
    repo.list.return_value = ([row,dict(row,ocid="different",region="us-phoenix-1")],None)
    reader = Row(tid="tenant",repos=Row(resources=repo))
    result = _combine({"warnings":[s[2]+" incomplete (OCI 404)." for s in SOURCES],"nodes":[]},reader,"us-ashburn-1","comp")
    assert result["source"] == "saved" and len(result["nodes"]) == 2
    assert result["nodes"][0]["uses"] == ["ocid1.vcn.oc1.iad.abc"]
    assert resource_snapshot(reader,{"id":subnet})[1]["fields"] == {"vcn_id":"ocid1.vcn.oc1.iad.abc"}
    assert admin.serve(None,"GET","/admin/api/admin/resource-snapshot",{})[0]==403


def test_compute_attachment_nodes_keep_distinct_volumes_and_interfaces():
    vm = Row(id="vm", display_name="test")
    def attached(**fields):
        return Row(instance_id="vm", lifecycle_state="ATTACHED", **fields)
    rows = {"list_instances": [vm],
            "list_boot_volumes": [Row(id="boot", display_name="System disk")],
            "list_boot_volume_attachments": [attached(boot_volume_id="boot")],
            "list_volume_attachments": [attached(volume_id="data"),
                Row(instance_id="vm", lifecycle_state="DETACHED", volume_id="old")],
            "list_vnic_attachments": [attached(vnic_id=v, subnet_id="sub") for v in ("a", "b")]}
    nodes = {n["id"]: n for n in _project(rows)["nodes"]}
    assert sorted(nodes["vm"]["uses"]) == ["a", "b", "boot", "data", "sub"]
    assert nodes["boot"]["name"] == "System disk"
    assert nodes["data"]["type"] == "Block volume"
    assert nodes["a"]["type"] == "VNIC" and nodes["a"]["uses"] == ["sub"]
    assert "old" not in nodes


def test_saved_inventory_filters_before_paging():
    from guard.db.resources import Resources
    db = Mock()
    db.table.return_value = "compass_v3_resource"
    db.query.return_value = []
    Resources(db).list("t1234567", "compartment", "scope", region="us-ashburn-1")
    sql, binds = db.query.call_args.args
    assert "res_cmp" in sql and "t.region = $region" in sql
    assert binds["region"] == "us-ashburn-1"


def test_live_ingress_only_internet_wide_ingress_and_direction():
    from guard.dependencies import _public_rules
    def rule(src, direction="INGRESS"):
        return Row(source=src, source_type="CIDR_BLOCK", direction=direction, protocol="6",
                   tcp_options=Row(destination_port_range=Row(min=443, max=443)))
    rules = [rule("::/0"), rule("10.0.0.0/8"), rule("0.0.0.0/0", "EGRESS")]
    assert _public_rules(rules) == [{"source": "::/0", "traffic": "TCP 443"}]


def test_live_paths_require_administrator():
    for mode in ("scopes", "1"):
        assert admin.serve(None, "GET", "/admin/api/admin/dependencies?exposure=" + mode,
                           {"x-compass-role": "viewer"})[0] == 403
