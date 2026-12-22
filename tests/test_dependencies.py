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


def test_inventory_batches_descendants_without_siblings(monkeypatch):
    from guard import dependencies
    from guard.compartments import CompartmentTree
    ids = {"p":None,"sub":"p","child":"sub","grandchild":"child","sibling":"p","other":"sub","more":"sub"}
    tree = CompartmentTree([Row(id=k,parent_id=v,path="/"+k) for k,v in ids.items()], "p")
    monkeypatch.setattr(dependencies,"_exposure",lambda ctx,region,cid: {
        "nodes":[{"id":cid,"type":"Subnet"}],"warnings":[]})
    first = dependencies._tree_page(None,tree,"r","sub","0")[1]
    assert first["total"] == 5 and first["next"] == 4
    last = dependencies._tree_page(None,tree,"r","sub","4")[1]
    assert last["next"] is None
    assert {n["compartment"] for n in first["nodes"] + last["nodes"]} == set(ids)-{"p","sibling"}


def test_network_analysis_is_admin_only_and_private_endpoints_are_not_tested():
    from guard.path_check import analyze
    for method in ["GET","POST"]:
        assert admin.serve(None,method,"/admin/api/admin/path-check",{"x-compass-role":"viewer"})[0]==403
    ctx = Mock()
    ctx.subscribed_regions.return_value = ["r"]
    args = {"region":"r","vnic":"ocid1.vnic.oc1.iad.demo","protocol":"TCP","port":443}
    ctx.client.return_value.get_vnic.return_value.data = Row(public_ip=None)
    assert analyze(ctx,"POST",args)[1]["status"] == "PRIVATE"
    assert analyze(ctx,"POST",dict(args,port=65536))[0] == 400
    ctx.client.return_value.get_path_analysis.assert_not_called()


def test_npa_reports_ambiguity_and_denial():
    from guard.path_check import analyze
    ctx = Mock()
    ctx.subscribed_regions.return_value = ["r"]
    args = {"region":"r","job":"example-work-request"}
    service = ctx.client.return_value
    service.get_work_request.return_value.data.status = "SUCCEEDED"
    paths = []
    service.list_work_request_results.return_value.data.items = [Row(paths=paths)]
    assert analyze(ctx,"GET",args)[1]["status"] == "INDETERMINATE"
    paths.append(Row(forward_route=Row(reachability_status="UNREACHABLE", nodes=[])))
    assert analyze(ctx,"GET",args)[1]["status"] == "UNREACHABLE"
    paths.append(Row(forward_route=Row(reachability_status="REACHABLE", nodes=[])))
    assert analyze(ctx,"GET",args)[1]["status"] == "INDETERMINATE"
