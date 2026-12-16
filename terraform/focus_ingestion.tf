variable "enable_focus_ingestion" {
  type        = bool
  default     = false
  description = "Stream the OCI internal Cost Explorer FOCUS feed into NoSQL hourly."
}
locals {
  focus_reader = var.enable_focus_ingestion && var.finops_web_bucket == "" && local.admin_domain_access
  # Explicit external data compartment reuses the existing compatible FinOps table.
  focus_external  = var.finops_data_compartment_id != "" || var.create_finops_table
  focus_table     = local.focus_external ? var.finops_table_name : "${replace(local.prefix, "-", "_")}_focus_charges"
  focus_scheduled = var.enable_focus_ingestion && var.activate_ingestion
}

resource "oci_functions_function" "focus" {
  count              = var.enable_focus_ingestion ? 1 : 0
  application_id     = oci_functions_application.app.id
  display_name       = "focus-ingest"
  memory_in_mbs      = 2048
  timeout_in_seconds = 300
  config = {
    FN_ROLE                = "focus_ingest"
    FINOPS_FOCUS_NAMESPACE = "axvl7chrr9th"
    FINOPS_FOCUS_BUCKET    = "internal-${var.tenancy_ocid}"
    FINOPS_IMPORT_CACHE    = "1"
    FINOPS_TABLE_NAME      = local.focus_table
    FINOPS_COMPARTMENT     = local.finops_data_compartment
  }
  lifecycle {
    precondition {
      condition     = local.functions_enabled && local.use_nosql && var.region == local.home_region && can(regex("^ocid1\\.tenancy\\.oc1\\.", var.tenancy_ocid))
      error_message = "The priced Cost Explorer feed requires the commercial realm, the home region, NoSQL and the Compass application."
    }
  }
  freeform_tags = var.freeform_tags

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

resource "oci_nosql_table" "focus_charges" {
  count          = var.enable_focus_ingestion && !local.focus_external ? 1 : 0
  compartment_id = local.finops_data_compartment
  name           = local.focus_table
  ddl_statement  = "CREATE TABLE ${local.focus_table} (period STRING, fileKey STRING, chunk INTEGER, payload STRING, latest STRING, PRIMARY KEY (SHARD(period), fileKey, chunk))"
  table_limits {
    capacity_mode      = "PROVISIONED"
    max_read_units     = 50
    max_write_units    = 10
    max_storage_in_gbs = 1
  }
  lifecycle {
    prevent_destroy = true
  }
  provisioner "local-exec" {
    command    = "sleep 16"
    on_failure = continue
  }
}

resource "oci_identity_policy" "focus_source" {
  count          = var.enable_focus_ingestion && var.create_iam ? 1 : 0
  provider       = oci.home
  compartment_id = var.tenancy_ocid
  name           = "${local.prefix}-focus-source"
  description    = "Read the billing tenancy's priced Cost Explorer feed"
  statements = [
    "Define tenancy focusreporting as ocid1.tenancy.oc1..aaaaaaaamhmra7tjzxzaronywihwj4ibgnifs27nxr5nvemeemmwtrtatr2q",
    "Endorse any-user to read objects in tenancy focusreporting where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.focus[0].id}', target.bucket.name = 'internal-${var.tenancy_ocid}'}",
  ]
}

resource "oci_identity_policy" "focus_rows" {
  count          = var.enable_focus_ingestion && var.create_iam ? 1 : 0
  provider       = oci.home
  compartment_id = local.finops_data_compartment
  name           = "${local.prefix}-focus-rows"
  description    = "Table-scoped Compass billing access"
  statements = concat([
    "Allow any-user to use nosql-rows in compartment id ${local.finops_data_compartment} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.focus[0].id}', target.nosql-table.name = '${local.focus_table}'}",
    ], local.focus_reader ? [
    "Allow any-user to read nosql-rows in compartment id ${local.finops_data_compartment} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.admin[0].id}', target.nosql-table.name = '${local.focus_table}'}",
  ] : [])
}

resource "oci_resource_scheduler_schedule" "focus" {
  count              = local.focus_scheduled ? 1 : 0
  compartment_id     = var.compartment_ocid
  display_name       = "${local.prefix}-hourly-focus"
  description        = "Stream priced FOCUS reports from Cost Explorer to Compass"
  action             = "START_RESOURCE"
  recurrence_type    = "CRON"
  recurrence_details = "2 * * * *"
  local_time_zone    = "UTC"
  resources {
    id = oci_functions_function.focus[0].id
  }
  depends_on = [oci_identity_policy.focus_rows, oci_identity_policy.focus_source, oci_nosql_table.focus_charges, oci_nosql_table.finops_charges]
}

resource "oci_identity_policy" "focus_schedule" {
  count          = local.focus_scheduled && var.create_iam ? 1 : 0
  provider       = oci.home
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-focus-schedule"
  description    = "Only the hourly schedule can invoke the FOCUS importer through this grant"
  statements = [for access in ["read fn-function", "use fn-invocation"] :
    "Allow any-user to ${access} in ${local.comp_ref} where all {request.principal.type = 'resourceschedule', request.principal.id = '${oci_resource_scheduler_schedule.focus[0].id}', target.function.id = '${oci_functions_function.focus[0].id}'}"
  ]
}
