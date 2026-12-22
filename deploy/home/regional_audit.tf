# Subscription discovery happens at Plan. Apply in the tenancy home region.
locals {
  ready_audit_regions = toset([for r in data.oci_identity_region_subscriptions.compass.region_subscriptions : r.region_name if r.state == "READY" && !r.is_home_region])
  audit_region_filter = length(local.relay_catalog) == 0 ? setunion([local.home_region], compact(var.admin_audit_regions)) : var.admin_audit_regions
  audit_regions       = local.audit_connector_enabled ? (length(local.audit_region_filter) > 0 ? setintersection(local.ready_audit_regions, local.audit_region_filter) : local.ready_audit_regions) : toset([])
  relay_settings = {
    prefix            = local.prefix
    compartment_id    = var.compartment_ocid
    tenancy_id        = var.tenancy_ocid
    namespace         = local.namespace
    home_region       = local.home_region
    archive           = terraform_data.release_source.output
    digest            = local.bundled_release_sha256
    event_function_id = try(oci_functions_function.event[0].id, null)
    invoke_endpoint   = try(oci_functions_function.event[0].invoke_endpoint, null)
    filter            = local.audit_filter
    batch_kbs         = var.event_batch_kbs
    batch_seconds     = var.event_batch_seconds
    tags              = var.freeform_tags
  }
  # Chunk statements below the per-policy limit and keep policy count bounded.
  relay_groups = { for i, regions in chunklist(sort(tolist(local.audit_regions)), 8) : tostring(i) => regions if var.create_iam }
}

resource "oci_identity_policy" "relay_code" {
  for_each       = local.relay_groups
  provider       = oci.home
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-relay-code-${each.key}"
  description    = "Regional relay applications can load their own Compass archive"
  statements = [for r in each.value :
    "Allow any-user to read objects in ${local.comp_ref} where all {request.principal.type = 'fnapp', request.principal.id = '${local.relay_applications[r]}', target.bucket.name = '${local.relay_buckets[r]}'}"
  ]
}

resource "oci_identity_policy" "relay_delivery" {
  for_each       = local.relay_groups
  provider       = oci.home
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-relay-delivery-${each.key}"
  description    = "Regional Audit connectors invoke their relay and relays invoke the home event handler"
  statements = flatten([for r in each.value : [for family in ["fn-function", "fn-invocation"] : [
    "Allow any-user to use ${family} in ${local.comp_ref} where all {request.principal.type = 'serviceconnector', request.principal.compartment.id = '${var.compartment_ocid}', target.function.id = '${local.relay_functions[r]}'}",
    "Allow any-user to use ${family} in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${local.relay_functions[r]}', target.function.id = '${oci_functions_function.event[0].id}'}"
  ]]])
}

resource "oci_identity_policy" "relay_admin" {
  for_each       = local.admin_enabled && var.enable_admin_audit_alerts ? local.relay_groups : {}
  provider       = oci.home
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-relay-admin-${each.key}"
  description    = "Compass Admin manages the filters on the registered regional connectors"
  statements = [for r in each.value :
    "Allow any-user to use serviceconnectors in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.admin[0].id}', target.serviceconnector.id = '${local.relay_connectors[r]}', any {request.operation = 'GetServiceConnector', request.operation = 'UpdateServiceConnector'}}"
  ]
}

output "audit_connectors_by_region" {
  description = "Connector OCIDs for checking delivery in each source region"
  value       = merge(local.relay_connectors, { for c in oci_sch_service_connector.audit_events : local.home_region => c.id })
  precondition {
    condition     = length(setsubtract(local.audit_regions, local.relay_catalog)) == 0
    error_message = "Update the Compass stack to include these newly available OCI regions: ${join(", ", setsubtract(local.audit_regions, local.relay_catalog))}."
  }
  precondition {
    condition     = !(var.deploy_application && var.enable_realtime_events && var.activate_ingestion) || var.region == one([for r in data.oci_identity_region_subscriptions.compass.region_subscriptions : r.region_name if r.is_home_region]) && local.home_region == var.region
    error_message = "Activate tenancy-wide Audit ingestion from the tenancy home region."
  }
}
