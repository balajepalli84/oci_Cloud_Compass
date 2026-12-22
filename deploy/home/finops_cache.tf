data "oci_identity_tenancy" "finops" {
  count      = local.focus_reader ? 1 : 0
  tenancy_id = var.tenancy_ocid
}

resource "oci_objectstorage_bucket" "finops_cache" {
  count          = local.focus_reader ? 1 : 0
  compartment_id = var.compartment_ocid
  namespace      = local.namespace
  name           = "${local.prefix}-finops-cache-${substr(var.compartment_ocid, -8, 8)}"
  access_type    = "NoPublicAccess"
  versioning     = "Enabled"
  freeform_tags  = var.freeform_tags
  defined_tags   = var.defined_tags
}

resource "oci_functions_function" "finops_cache" {
  count              = local.focus_reader ? 1 : 0
  application_id     = oci_functions_application.app.id
  display_name       = "finops-dashboard-cache"
  memory_in_mbs      = 2048
  timeout_in_seconds = 300
  freeform_tags      = var.freeform_tags
  config = {
    FN_ROLE                      = "finops_cache"
    FINOPS_MODE                  = "CACHE"
    FINOPS_MANAGED_CACHE         = "1"
    FINOPS_WEB_BUCKET            = oci_objectstorage_bucket.finops_cache[0].name
    FINOPS_NAMESPACE             = local.namespace
    FINOPS_COMPARTMENT           = local.finops_data_compartment
    FINOPS_TABLE_NAME            = local.focus_table
    FINOPS_PERIOD_PREFIX         = "priced:"
    FINOPS_CHILD_BUDGETS         = "1"
    FINOPS_PRIMARY_TENANCY       = data.oci_identity_tenancy.finops[0].name
    FINOPS_COMPARTMENT_TENANCIES = jsonencode({ (data.oci_identity_tenancy.finops[0].name) = var.tenancy_ocid })
    FINOPS_BUDGET_TENANCIES      = jsonencode({ (data.oci_identity_tenancy.finops[0].name) = var.tenancy_ocid })
  }
  source_details {
    source_type = "ARCHIVE"
    handler     = "func.handler"
    archive_source_details {
      archive_source_type = "OBJECT_STORAGE_ARCHIVE"
      namespace           = local.namespace
      bucket              = oci_objectstorage_bucket.code.name
      object              = local.application_code_object
      object_version_id   = local.bundled_version_id
    }
    runtime_config {
      runtime_config_type          = var.runtime_update_mode
      functions_runtime_name       = var.python_runtime
      functions_runtime_version_id = var.python_runtime_version_id != "" ? var.python_runtime_version_id : null
    }
  }
  depends_on = [oci_identity_policy.code_read]
}

locals {
  finops_cache_principal = local.focus_reader ? "request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.finops_cache[0].id}'" : ""
  finops_cache_bucket    = local.focus_reader ? "target.bucket.name = '${oci_objectstorage_bucket.finops_cache[0].name}'" : ""
}

resource "oci_identity_policy" "finops_cache" {
  count          = local.focus_reader && var.create_iam ? 1 : 0
  provider       = oci.home
  compartment_id = var.tenancy_ocid
  name           = "${local.prefix}-finops-cache"
  description    = "Refresh the private dashboard snapshots and primary tenancy lookups"
  statements = [
    "Allow any-user to inspect compartments in tenancy where all {${local.finops_cache_principal}}",
    "Allow any-user to read usage-budgets in tenancy where all {${local.finops_cache_principal}, request.operation = 'ListBudgets'}",
    "Allow any-user to read nosql-rows in compartment id ${local.finops_data_compartment} where all {${local.finops_cache_principal}, target.nosql-table.name = '${local.focus_table}'}",
    "Allow any-user to read objects in ${local.comp_ref} where all {${local.finops_cache_principal}, ${local.finops_cache_bucket}}",
    "Allow any-user to manage objects in ${local.comp_ref} where all {${local.finops_cache_principal}, ${local.finops_cache_bucket}, target.object.name = /private*/, any {request.permission = 'OBJECT_CREATE', request.permission = 'OBJECT_OVERWRITE'}}",
    "Allow any-user to read objects in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.admin[0].id}', ${local.finops_cache_bucket}}",
  ]
}

resource "oci_resource_scheduler_schedule" "finops_cache" {
  count              = local.focus_reader && var.activate_ingestion ? 1 : 0
  compartment_id     = var.compartment_ocid
  display_name       = "${local.prefix}-daily-finops-cache"
  description        = "Build the 7-, 14- and 30-day Cost views and rolling data for live filters"
  action             = "START_RESOURCE"
  recurrence_type    = "CRON"
  recurrence_details = "0 12 * * *"
  local_time_zone    = "UTC"
  resources {
    id = oci_functions_function.finops_cache[0].id
  }
  depends_on = [oci_identity_policy.finops_cache, oci_nosql_table.focus_charges, oci_nosql_table.finops_charges]
}

resource "oci_identity_policy" "finops_cache_schedule" {
  count          = local.focus_reader && var.activate_ingestion && var.create_iam ? 1 : 0
  provider       = oci.home
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-finops-cache-schedule"
  description    = "Allow the daily schedule to run its cache function"
  statements = [for access in ["read fn-function", "use fn-invocation"] :
    "Allow any-user to ${access} in ${local.comp_ref} where all {request.principal.type = 'resourceschedule', request.principal.id = '${oci_resource_scheduler_schedule.finops_cache[0].id}', target.function.id = '${oci_functions_function.finops_cache[0].id}'}"
  ]
}

resource "oci_monitoring_alarm" "finops_functions" {
  for_each                                      = local.focus_reader ? toset(["Error", "Throttled"]) : toset([])
  compartment_id                                = var.compartment_ocid
  metric_compartment_id                         = var.compartment_ocid
  display_name                                  = "${local.prefix} Functions ${each.key}"
  namespace                                     = "oci_faas"
  query                                         = "FunctionResponseCount[5m]{applicationId = \"${oci_functions_application.app.id}\", responseType = \"${each.key}\"}.groupBy(resourceId).sum() > 0"
  pending_duration                              = "PT1M"
  severity                                      = "CRITICAL"
  destinations                                  = [oci_ons_notification_topic.default.id]
  is_enabled                                    = true
  is_notifications_per_metric_dimension_enabled = true
  freeform_tags                                 = var.freeform_tags
}
