"""The functions shown on the Admin screen, read at runtime from this deployment's Functions application.

Terraform cannot give a function its own OCID, so the list is not stored in configuration: the admin
function lists the functions of its own application (FN_APP_ID, set by OCI Functions) instead. That
needs one compartment-scoped grant: read fn-function for the admin function.
"""
from __future__ import annotations

import logging
import os

import oci

log = logging.getLogger("guard.deployment")

# display name -> (role, what it does, what starts it)
ROLES = {
    "orchestrator": ("orchestrator", "Plans a run from the rules file and starts one worker per region, resource type and shard",
                     "Resource Scheduler and Run now / Scan now"),
    "worker": ("worker", "Lists resources, evaluates the CIS and custom rules, records configuration changes and sends notifications",
               "Started by the orchestrator"),
    "custom-checks": ("custom", "Runs customer-written checks with a read-only identity after their SHA-256 is authorized",
                      "Called by the worker for authorized custom checks"),
    "event": ("event", "Reads batches of Audit log entries and records Activity", "OCI Audit through Connector Hub"),
    "viewer": ("api", "Serves the read-only dashboard data", "API Gateway /viewer/"),
    "admin": ("admin", "Edits the rules, records admin activity, suppresses findings and starts runs",
              "API Gateway /admin/ (signed-in users)"),
}


def functions(ctx, app_id: str | None = None) -> list[dict]:
    """Active functions of the application, in a stable order. [] when the application is unknown or unreadable."""
    app_id = app_id or os.environ.get("FN_APP_ID")
    if not app_id:
        return []
    try:
        client = ctx.client(oci.functions.FunctionsManagementClient)
        items = oci.pagination.list_call_get_all_results(client.list_functions, app_id, lifecycle_state="ACTIVE").data
    except oci.exceptions.ServiceError:
        log.warning("could not list the deployment's functions", exc_info=True)
        return []
    order = list(ROLES)
    out = []
    for fn in sorted(items, key=lambda f: (order.index(f.display_name) if f.display_name in ROLES else len(order), f.display_name)):
        role, does, trigger = ROLES.get(fn.display_name, (fn.display_name, "", ""))
        out.append({"role": role, "name": fn.display_name, "id": fn.id, "memory_mb": fn.memory_in_mbs,
                    "timeout_s": fn.timeout_in_seconds, "does": does, "trigger": trigger})
    return out
