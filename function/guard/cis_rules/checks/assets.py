"""CIS section 6: Asset Management. Logic follows Oracle's CIS reports script (cis_reports.py)."""
from __future__ import annotations

from .. import sources
from .registry import Violation, scan

SERVICE_COMPARTMENTS = {"ManagedCompartmentForPaaS"}   # created by Oracle services, not by the tenant


@scan("6.1")
def check_6_1(ctx):
    """At least one compartment exists to hold resources (the root compartment is not used directly)."""
    if not [n for n in sources.compartment_names(ctx) if n not in SERVICE_COMPARTMENTS]:
        return Violation("The tenancy has no compartments; every resource lives in the root compartment",
                         resource_id=ctx.tenancy_id, resource_name="root compartment", compartment_id=ctx.tenancy_id)


@scan("6.2", scope="regional")
def check_6_2(ctx):
    """No VCN, compute, storage or database resource is created in the root compartment."""
    return [Violation(f"{r['type']} {r['name']} is in the root compartment", resource_id=r["id"],
                      resource_name=r["name"], compartment_id=ctx.tenancy_id, details={"resource_type": r["type"]})
            for r in sources.root_resources(ctx, ctx.region)]
