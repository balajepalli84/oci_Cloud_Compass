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
