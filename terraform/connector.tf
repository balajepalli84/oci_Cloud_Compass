# Near-real-time change capture. Two ways in, one function:
#
#   OCI Events rule (all event types in one, below)  ->  event function
#   Audit log -> Connector Hub (filtered to event names) -> event function
#
# One Events rule lists every event type; the rules cover the operations the Events service publishes (users, groups, policies, security lists, NSGs,
# internet gateways, keys, buckets). The connector carries the rest and every Audit-log alert in the rules file, and
# its filter is built from the event names in events.json and rules.json, so it never forwards the whole Audit log.
# The scan daily remains the safety net and covers every region and every other resource type.

resource "oci_events_rule" "trigger" {
  for_each       = local.realtime_enabled ? local.event_rules : {}
  compartment_id = var.tenancy_ocid # a rule in the root compartment applies tenancy-wide
  display_name   = "${local.prefix}-${each.key}"
  description    = "OCI Config Guard: watched events -> event function"
  is_enabled     = true
  condition      = jsonencode({ eventType = each.value })
  actions {
    actions {
      action_type = "FAAS"
      is_enabled  = true
      function_id = oci_functions_function.event[0].id
    }
  }
  freeform_tags = var.freeform_tags
  depends_on    = [oci_identity_policy.connector_project]
}

resource "oci_sch_service_connector" "audit_events" {
  count          = local.audit_connector_enabled ? 1 : 0
  compartment_id = var.compartment_ocid
  display_name   = "${local.prefix}-audit-events"
  description    = "Audit log entries for the listed event names -> OCI Config Guard event function"

  source {
    kind = "logging"
    log_sources {
      compartment_id = var.tenancy_ocid
      log_group_id   = "_Audit_Include_Subcompartment"
    }
  }

  tasks {
    kind      = "logRule"
    condition = local.audit_filter
  }

  target {
    kind              = "functions"
    function_id       = oci_functions_function.event[0].id
    batch_size_in_kbs = var.event_batch_kbs
    batch_time_in_sec = var.event_batch_seconds
  }

  freeform_tags = var.freeform_tags
  depends_on    = [oci_identity_policy.scanner, oci_identity_policy.connector_project]
}

# The connector's own run log: shows batches delivered to the function and any authorization errors.
# Off by default: the Logging "service" value for Connector Hub is not confirmed ("sch" was rejected with
# "Unknown service"). Enable the log in the Console instead (connector > Logs > Enable), or set
# enable_connector_log = true and adjust service/resource below once you know the value.
resource "oci_logging_log" "connector_run" {
  count        = local.audit_connector_enabled && var.enable_function_logs && var.enable_connector_log ? 1 : 0
  display_name = "${local.prefix}-connector-run"
  log_group_id = oci_logging_log_group.fn[0].id
  log_type     = "SERVICE"
  is_enabled   = true
  configuration {
    compartment_id = var.compartment_ocid
    source {
      category    = "runlog"
      resource    = oci_sch_service_connector.audit_events[0].id
      service     = "sch"
      source_type = "OCISERVICE"
    }
  }
  freeform_tags = var.freeform_tags
}

resource "oci_events_rule" "release_changes" {
  count          = local.audit_connector_enabled ? 1 : 0
  compartment_id = var.compartment_ocid
  display_name   = "${local.prefix}-release-changes"
  is_enabled     = true
  condition = jsonencode({
    eventType = [for verb in ["create", "update", "delete"] : "com.oraclecloud.objectstorage.${verb}object"]
    data      = { additionalDetails = { bucketName = [oci_objectstorage_bucket.code.name] } }
  })
  actions {
    actions {
      action_type = "FAAS"
      is_enabled  = true
      function_id = oci_functions_function.event[0].id
    }
  }
  depends_on = [oci_identity_policy.connector_project]
}
