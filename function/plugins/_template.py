"""Copy this file to a new name (no leading underscore), edit, then reference it from a rule:

  {"id": "CUS-100", "plugin": "my_check", "resource_type": "compute_instance", "severity": "MEDIUM",
   "settings": {"anything": "you need"}}

Files starting with "_" are not loaded. Test locally without any OCI access:
  python3 -I scripts/test_plugin.py my_check --resource examples/sample_instance.json --settings '{"anything":1}'
"""
from guard.plugin_api import Violation, resource_check, scan_check  # noqa: F401


# ---- Option A: look at each resource the framework already collected -------------------------------
@resource_check("my_check", resource_types=["compute_instance"])
def check(resource, ctx):
    """resource: normalized dict (docs/RESOURCE_TYPES.md). ctx.settings: the rule's "settings"."""
    problems = []
    # if resource.get("shape") == "VM.Standard2.1":
    #     problems.append(Violation("old shape", check="shape", details={"shape": resource["shape"]}))
    return problems          # [] / None = compliant; return several Violations to run many checks at once


# ---- Option B: do your own API calls over the in-scope compartments --------------------------------
# @scan_check("my_scan", scope="regional", sharded=True)     # or scope="tenancy" to run once, home region
# def scan(ctx):
#     import oci
#     client = ctx.client(oci.core.VirtualNetworkClient)
#     for cid in ctx.compartment_ids:
#         for vcn in ctx.list_all(client.list_vcns, cid):
#             if not vcn.dns_label:
#                 yield Violation("VCN has no DNS label", resource_id=vcn.id, resource_name=vcn.display_name,
#                                 compartment_id=cid)
