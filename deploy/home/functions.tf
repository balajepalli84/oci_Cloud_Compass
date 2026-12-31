resource "oci_logging_log_group" "fn" {
  count          = var.enable_function_logs ? 1 : 0
  compartment_id = var.compartment_ocid
  display_name   = "${local.prefix}-logs"
  freeform_tags  = var.freeform_tags
}

resource "oci_logging_log" "fn_invoke" {
  count        = var.enable_function_logs ? 1 : 0
  display_name = "${local.prefix}-invoke"
  log_group_id = oci_logging_log_group.fn[0].id
  log_type     = "SERVICE"
  is_enabled   = true
  configuration {
    compartment_id = var.compartment_ocid
    source {
      category    = "invoke"
      resource    = oci_functions_application.app.id
      service     = "functions"
      source_type = "OCISERVICE"
    }
  }
  freeform_tags = var.freeform_tags
}

resource "oci_functions_application" "app" {
  compartment_id = var.compartment_ocid
  display_name   = "${local.prefix}-app"
  subnet_ids     = [local.subnet_id]
  shape          = "GENERIC_X86"
  freeform_tags  = var.freeform_tags
}

locals {
  common_config = {
    OVERVIEW_SUMMARY_BUCKET = local.overview_summary_bucket
    NAMESPACE               = local.namespace
    CONFIG_BUCKET           = local.data_names.config
    CONFIG_OBJECT           = "rules.json"
    FINDINGS_BUCKET         = local.data_names.findings
    HISTORY_BUCKET          = local.data_names.history
    DEFAULT_TOPIC_ID        = oci_ons_notification_topic.default.id
    CUSTOM_BUCKET           = var.enable_custom_checks ? oci_objectstorage_bucket.custom[0].name : ""
    SHARD_SIZE              = tostring(var.shard_size)
    FN_TIMEOUT_SECONDS      = tostring(var.function_timeout_seconds)
    LOG_LEVEL               = var.log_level
    DATA_BACKEND            = var.data_backend
    DATA_COMPARTMENT        = var.compartment_ocid
    NOSQL_WRITE_REGIONS     = local.use_nosql ? (var.nosql_regional_writes ? join(",", sort(tolist(var.nosql_replica_regions))) : var.region) : ""
    NOSQL_INDEX_READY       = tostring(local.use_nosql && var.nosql_findings_index_ready)
    NOSQL_TABLE_AUDIT       = local.use_nosql ? oci_objectstorage_bucket.table_audit[0].name : ""
    ACTIVITY_TABLE          = local.data_names.activity
    HISTORY_ROWS_TABLE      = local.history_rows_table
    HISTORY_ROWS_READY      = tostring(local.indexed_history && var.nosql_indexed_history_ready)
    FINDINGS_TTL_DAYS       = tostring(var.findings_retention_days)
    HISTORY_TTL_DAYS        = tostring(var.history_retention_days)
    ADMIN_AUDIT_TTL_DAYS    = tostring(var.audit_retention_days)
    AUDIT_ONLY              = tostring(local.use_nosql)
  }
}

locals {
  source_details = {
    handler = "func.handler" # function/func.py -> handler(ctx, data)
  }
}

# Runs customer code (custom checks). It has its own identity with read-only permissions (iam.tf) and no access to the
# findings, history or audit buckets, so customer code can read what Terraform lets it read and nothing more. Workers call it
# synchronously and turn what it returns into findings.
resource "oci_functions_function" "custom" {
  count              = local.functions_enabled && var.enable_custom_checks ? 1 : 0
  application_id     = oci_functions_application.custom[0].id
  display_name       = "custom-checks"
  memory_in_mbs      = var.custom_function_memory_mb
  timeout_in_seconds = 300
  config = {
    FN_ROLE            = "custom"
    DATA_BACKEND       = var.data_backend
    DATA_COMPARTMENT   = var.compartment_ocid
    CONFIG_BUCKET      = local.data_names.config
    NAMESPACE          = local.namespace
    CUSTOM_BUCKET      = oci_objectstorage_bucket.custom[0].name
    LOG_LEVEL          = var.log_level
    FN_TIMEOUT_SECONDS = "300"
  }
  freeform_tags = var.freeform_tags

  source_details {
    source_type = "ARCHIVE"
    handler     = local.source_details.handler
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

# The worker is created first because the orchestrator needs its OCID and invoke endpoint.
# Both functions come from the same code-only archive; FN_ROLE selects the behaviour.
resource "oci_functions_function" "worker" {
  count              = local.functions_enabled ? 1 : 0
  application_id     = oci_functions_application.app.id
  display_name       = "worker"
  memory_in_mbs      = var.worker_memory_mb
  timeout_in_seconds = var.function_timeout_seconds
  # Workers are always started detached, which allows a longer limit than the 300 s synchronous maximum.
  detached_mode_timeout_in_seconds = var.worker_detached_timeout_seconds
  config = merge(local.common_config, { FN_ROLE = "worker", COMPASS_VIEWER_URL = local.viewer_enabled ? "https://${oci_apigateway_gateway.viewer[0].hostname}/viewer" : "", FN_TIMEOUT_SECONDS = tostring(var.worker_detached_timeout_seconds) },
    var.enable_custom_checks ? tomap({
      CUSTOM_FUNCTION_ID     = oci_functions_function.custom[0].id
      CUSTOM_INVOKE_ENDPOINT = oci_functions_function.custom[0].invoke_endpoint
  }) : tomap({}), local.v3_env)
  freeform_tags = var.freeform_tags

  source_details {
    source_type = "ARCHIVE"
    handler     = local.source_details.handler
    archive_source_details {
      archive_source_type = "OBJECT_STORAGE_ARCHIVE"
      namespace           = local.namespace
      bucket              = oci_objectstorage_bucket.code.name
      object              = coalesce(var.worker_code_object, local.application_code_object)
      object_version_id   = var.worker_code_object == "" ? local.bundled_version_id : null
    }
    runtime_config {
      runtime_config_type          = var.runtime_update_mode
      functions_runtime_name       = var.python_runtime
      functions_runtime_version_id = var.python_runtime_version_id != "" ? var.python_runtime_version_id : null
    }
  }

  depends_on = [oci_identity_policy.code_read]
}

resource "oci_functions_function" "orchestrator" {
  count              = local.functions_enabled ? 1 : 0
  application_id     = oci_functions_application.app.id
  display_name       = "orchestrator"
  memory_in_mbs      = var.orchestrator_memory_mb
  timeout_in_seconds = var.function_timeout_seconds
  # Started detached by the schedule and by Run now: up to 3600 s, enough to start thousands of workers.
  detached_mode_timeout_in_seconds = var.orchestrator_detached_timeout_seconds
  config = merge(local.common_config, local.fleet_source_env, {
    FN_TIMEOUT_SECONDS           = tostring(var.orchestrator_detached_timeout_seconds)
    COMPASS_VIEWER_URL           = local.viewer_enabled ? "https://${oci_apigateway_gateway.viewer[0].hostname}/viewer" : ""
    FN_ROLE                      = "orchestrator"
    NOSQL_CURRENT_FINDINGS_READY = tostring(local.use_nosql && var.nosql_current_findings_ready)
    WORKER_FUNCTION_ID           = oci_functions_function.worker[0].id
    WORKER_INVOKE_ENDPOINT       = oci_functions_function.worker[0].invoke_endpoint
    DISPATCH_PACE_MS             = tostring(var.dispatch_pace_ms)
    RETRY_WORKER_SECONDS         = tostring(var.worker_detached_timeout_seconds)
    FULL_SWEEP_HOURS             = tostring(var.full_sweep_hours)
  }, local.v3_read_env)
  freeform_tags = var.freeform_tags

  # A run that fails or times out (the orchestrator is killed without writing anything) is sent to the notification topic.
  dynamic "failure_destination" {
    for_each = var.enable_failure_destination ? [1] : []
    content {
      kind     = "NOTIFICATION"
      topic_id = oci_ons_notification_topic.default.id
    }
  }

  source_details {
    source_type = "ARCHIVE"
    handler     = local.source_details.handler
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

# Receives batches of Audit log entries from Connector Hub (see connector.tf) and records the changes.
resource "oci_functions_function" "event" {
  count              = local.realtime_enabled ? 1 : 0
  application_id     = oci_functions_application.app.id
  display_name       = "event"
  memory_in_mbs      = var.event_memory_mb
  timeout_in_seconds = var.function_timeout_seconds
  config             = merge(local.common_config, { FN_ROLE = "event", COMPASS_VIEWER_URL = local.viewer_enabled ? "https://${oci_apigateway_gateway.viewer[0].hostname}/viewer" : "", COMPASS_RELEASE_BUCKET = oci_objectstorage_bucket.code.name }, local.v3_env)
  freeform_tags      = var.freeform_tags

  source_details {
    source_type = "ARCHIVE"
    handler     = local.source_details.handler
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
