# Independent stacks each own one marker. Removing a relay removes its marker.
resource "oci_objectstorage_bucket" "relay_registry" {
  count          = length(local.relay_catalog) == 0 && local.audit_connector_enabled ? 1 : 0
  compartment_id = var.compartment_ocid
  namespace      = local.namespace
  name           = "${local.prefix}-audit-registry"
  access_type    = "NoPublicAccess"
  freeform_tags  = var.freeform_tags

  lifecycle { prevent_destroy = true }
}

resource "oci_objectstorage_object" "relay_core" {
  count        = length(oci_objectstorage_bucket.relay_registry)
  namespace    = local.namespace
  bucket       = oci_objectstorage_bucket.relay_registry[0].name
  object       = "core.json"
  content_type = "application/json"
  content = jsonencode(merge(local.relay_settings, {
    archive  = null
    admin_id = local.admin_enabled && var.enable_admin_audit_alerts ? oci_functions_function.admin[0].id : null
  }))
}

resource "oci_identity_policy" "relay_registry_list" {
  count          = var.create_iam && local.admin_enabled && var.enable_admin_audit_alerts ? length(oci_objectstorage_bucket.relay_registry) : 0
  provider       = oci.home
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-relay-registry-list"
  description    = "Compass Admin lists registered regional Audit connectors"
  statements     = ["Allow any-user to inspect objects in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.admin[0].id}', target.bucket.name = '${oci_objectstorage_bucket.relay_registry[0].name}'}"]
}

output "regional_audit_registry_bucket" {
  value       = try(oci_objectstorage_bucket.relay_registry[0].name, null)
  description = "Home registry bucket to select when creating regional Audit add-on stacks."
}

output "regional_audit_ready_regions" {
  description = "READY non-home target region identifiers for independent add-on stacks."
  value       = length(oci_objectstorage_bucket.relay_registry) > 0 ? sort(tolist(local.ready_audit_regions)) : []
}
