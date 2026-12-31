resource "oci_objectstorage_bucket" "validator_reports" {
  count          = local.focus_reader ? 1 : 0
  compartment_id = var.compartment_ocid
  namespace      = local.namespace
  name           = "${local.prefix}-validator-reports-${substr(var.compartment_ocid, -8, 8)}"
  access_type    = "NoPublicAccess"
  freeform_tags  = var.freeform_tags
  defined_tags   = var.defined_tags
}

resource "oci_functions_function" "cache_validator" {
  count              = local.focus_reader ? 1 : 0
  application_id     = oci_functions_application.app.id
  display_name       = "finops-cache-validator"
  memory_in_mbs      = 2048
  timeout_in_seconds = 300
  freeform_tags      = var.freeform_tags
  config = {
    FN_ROLE                   = "cache_validator"
    FINOPS_IMPORT_CACHE       = "1"
    FINOPS_PRIMARY_TENANCY    = data.oci_identity_tenancy.finops[0].name
    FINOPS_NAMESPACE          = local.namespace
    FINOPS_WEB_BUCKET         = oci_objectstorage_bucket.finops_cache[0].name
    FINOPS_COMPARTMENT        = local.finops_data_compartment
    FINOPS_TABLE_NAME         = local.focus_table
    VALIDATOR_REPORT_BUCKET   = oci_objectstorage_bucket.validator_reports[0].name
    VALIDATOR_APP_COMPARTMENT = var.compartment_ocid
    VALIDATOR_FUNCTIONS = jsonencode({
      Importer = oci_functions_function.focus[0].id
      Cache    = oci_functions_function.finops_cache[0].id
      Admin    = oci_functions_function.admin[0].id
    })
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
  validator_principal = local.focus_reader ? "request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.cache_validator[0].id}'" : ""
  validator_report    = local.focus_reader ? "target.bucket.name = '${oci_objectstorage_bucket.validator_reports[0].name}', target.object.name = 'validator/finops-health.json'" : ""
}

resource "oci_identity_policy" "cache_validator" {
  count          = local.focus_reader && var.create_iam ? 1 : 0
  provider       = oci.home
  compartment_id = var.tenancy_ocid
  name           = "${local.prefix}-cache-validator"
  description    = "Check FinOps cache layers and publish the validator report for Admin"
  statements = [
    "Allow any-user to read objects in ${local.comp_ref} where all {${local.validator_principal}, ${local.finops_cache_bucket}, target.object.name = /private*/}",
    "Allow any-user to read nosql-rows in compartment id ${local.finops_data_compartment} where all {${local.validator_principal}, target.nosql-table.name = '${local.focus_table}'}",
    "Allow any-user to read metrics in ${local.comp_ref} where all {${local.validator_principal}, target.metrics.namespace = 'oci_faas'}",
    "Allow any-user to manage objects in ${local.comp_ref} where all {${local.validator_principal}, ${local.validator_report}, any {request.permission = 'OBJECT_READ', request.permission = 'OBJECT_CREATE', request.permission = 'OBJECT_OVERWRITE'}}",
    "Allow any-user to read objects in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.admin[0].id}', ${local.validator_report}}",
  ]
}

resource "oci_resource_scheduler_schedule" "cache_validator" {
  count              = local.focus_reader && var.activate_ingestion ? 1 : 0
  compartment_id     = var.compartment_ocid
  display_name       = "${local.prefix}-hourly-cache-validator"
  description        = "Validate dashboard caches and record errors in Admin"
  action             = "START_RESOURCE"
  recurrence_type    = "CRON"
  recurrence_details = "30 * * * *"
  local_time_zone    = "UTC"
  resources {
    id = oci_functions_function.cache_validator[0].id
  }
  depends_on = [oci_identity_policy.cache_validator, oci_nosql_table.focus_charges, oci_nosql_table.finops_charges]
}

resource "oci_identity_policy" "cache_validator_schedule" {
  count          = local.focus_reader && var.activate_ingestion && var.create_iam ? 1 : 0
  provider       = oci.home
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-validator-schedule"
  description    = "Allow the hourly schedule to invoke its validator"
  statements = [for access in ["read fn-function", "use fn-invocation"] :
    "Allow any-user to ${access} in ${local.comp_ref} where all {request.principal.type = 'resourceschedule', request.principal.id = '${oci_resource_scheduler_schedule.cache_validator[0].id}', target.function.id = '${oci_functions_function.cache_validator[0].id}'}"
  ]
}
