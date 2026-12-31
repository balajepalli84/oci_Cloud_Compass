resource "oci_objectstorage_bucket" "config" {
  count          = local.use_nosql ? 0 : 1
  compartment_id = var.compartment_ocid
  namespace      = local.namespace
  name           = "${local.prefix}-config"
  access_type    = "NoPublicAccess"
  versioning     = "Enabled" # keep history of rule changes
  freeform_tags  = var.freeform_tags
  defined_tags   = var.defined_tags

  lifecycle { prevent_destroy = true }
}

resource "oci_objectstorage_bucket" "findings" {
  count          = local.use_nosql ? 0 : 1
  compartment_id = var.compartment_ocid
  namespace      = local.namespace
  name           = "${local.prefix}-findings"
  access_type    = "NoPublicAccess"
  versioning     = "Disabled"
  freeform_tags  = var.freeform_tags
  defined_tags   = var.defined_tags

  lifecycle { prevent_destroy = true }
}

# WORM history: immutable configuration change records. OCI does not allow retention rules together with
# object versioning, so history is versioned by key instead: one object per change, never overwritten.
# Change tracking is always on, so the bucket no longer has a count. This keeps the existing (possibly locked)
# bucket in state instead of destroying it.
moved {
  from = oci_objectstorage_bucket.history
  to   = oci_objectstorage_bucket.history[0]
}

resource "oci_objectstorage_bucket" "history" {
  count          = local.use_nosql ? 0 : 1
  compartment_id = var.compartment_ocid
  namespace      = local.namespace
  name           = "${local.prefix}-history"
  access_type    = "NoPublicAccess"
  versioning     = "Disabled"
  freeform_tags  = var.freeform_tags
  defined_tags   = var.defined_tags

  retention_rules {
    display_name = "worm-change-history"
    duration {
      time_amount = var.history_retention_days
      time_unit   = "DAYS"
    }
    time_rule_locked = var.history_lock_time != "" ? var.history_lock_time : null
  }

  lifecycle {
    prevent_destroy = true

    precondition {
      condition     = var.history_lock_time == "" ? true : timecmp(var.history_lock_time, timeadd(timestamp(), "480h")) <= 0 # ?: only evaluates the chosen branch; || would call timecmp("") and fail
      error_message = "history_lock_time must be no more than 20 days from now (and OCI requires at least 14 days when the lock is first set)."
    }
  }
}

# WORM audit trail of the admin screen: one object per save or restore of the rules (who, when, from where, what
# changed). A separate bucket from the change history so it can have its own retention and access. Retention rules
# cannot be combined with versioning, so every record is a new key and is never overwritten.
resource "oci_objectstorage_bucket" "audit" {
  count          = local.admin_enabled && !local.use_nosql ? 1 : 0
  compartment_id = var.compartment_ocid
  namespace      = local.namespace
  name           = "${local.prefix}-audit"
  access_type    = "NoPublicAccess"
  versioning     = "Disabled"
  freeform_tags  = var.freeform_tags
  defined_tags   = var.defined_tags

  retention_rules {
    display_name = "worm-admin-audit"
    duration {
      time_amount = var.audit_retention_days
      time_unit   = "DAYS"
    }
    time_rule_locked = var.audit_lock_time != "" ? var.audit_lock_time : null
  }

  lifecycle {
    prevent_destroy = true

    precondition {
      condition     = var.audit_lock_time == "" ? true : timecmp(var.audit_lock_time, timeadd(timestamp(), "480h")) <= 0 # ?: only evaluates the chosen branch; || would call timecmp("") and fail
      error_message = "audit_lock_time must be no more than 20 days from now (and OCI requires at least 14 days when the lock is first set)."
    }
  }
}

# Preserve the immutable journal of NoSQL changes across upgrades.
resource "oci_objectstorage_bucket" "table_audit" {
  count          = local.use_nosql ? 1 : 0
  compartment_id = var.compartment_ocid
  namespace      = local.namespace
  name           = "${local.prefix}-table-audit"
  access_type    = "NoPublicAccess"
  versioning     = "Disabled"
  freeform_tags  = var.freeform_tags

  retention_rules {
    display_name = "worm-nosql-table-audit"
    duration {
      time_amount = var.audit_retention_days
      time_unit   = "DAYS"
    }
  }

  lifecycle { prevent_destroy = true }
}

resource "oci_objectstorage_bucket" "code" {
  compartment_id        = var.compartment_ocid
  namespace             = local.namespace
  name                  = "${local.prefix}-code"
  object_events_enabled = local.audit_connector_enabled
  access_type           = "NoPublicAccess"
  versioning            = local.use_nosql && var.code_object != "" ? "Disabled" : "Enabled"
  freeform_tags         = var.freeform_tags
  defined_tags          = local.use_nosql && length(var.defined_tags) == 0 ? null : var.defined_tags

  dynamic "retention_rules" {
    for_each = local.use_nosql && var.code_object != "" ? [var.nosql_code_retention_days] : []
    content {
      display_name = "worm-function-code"
      duration {
        time_amount = retention_rules.value
        time_unit   = "DAYS"
      }
    }
  }
}

resource "oci_objectstorage_object" "rules" {
  count        = local.use_nosql ? 0 : 1
  namespace    = local.namespace
  bucket       = oci_objectstorage_bucket.config[0].name
  object       = "rules.json"
  content      = file(var.rules_file) # content (not source) so edits to the file show up in plan
  content_type = "application/json"

  lifecycle {
    ignore_changes = [content] # after the first apply, rules are managed by uploading to the bucket
    precondition {
      condition     = can(local.rules_document.rules) && length(local.rules_document.rules) > 0
      error_message = "rules_file must be a JSON document with a non-empty \"rules\" array (see examples/rules.json)."
    }
  }
}

resource "oci_objectstorage_object_lifecycle_policy" "findings" {
  count     = var.findings_retention_days > 0 && !local.use_nosql ? 1 : 0
  namespace = local.namespace
  bucket    = oci_objectstorage_bucket.findings[0].name

  rules {
    name        = "expire-history"
    action      = "DELETE"
    is_enabled  = true
    target      = "objects"
    time_amount = var.findings_retention_days
    time_unit   = "DAYS"
    object_name_filter {
      inclusion_prefixes = ["findings/", "summaries/", "runs/"]
    }
  }

  # The Object Storage service principal needs the policy in iam.tf first.
  depends_on = [oci_identity_policy.objectstorage_lifecycle]
}

# A read-only description of what this stack created, written by Terraform and shown on the Admin screen so
# nobody has to go looking for a bucket name or a function OCID. Re-applying the stack refreshes it.
resource "oci_objectstorage_object" "deployment" {
  count        = local.use_nosql ? 0 : 1
  namespace    = local.namespace
  bucket       = oci_objectstorage_bucket.config[0].name
  object       = "deployment.json"
  content_type = "application/json"
  content      = jsonencode(local.deployment_document)
}

locals {
  deployment_document = {
    generated_by = "terraform"
    region       = var.region
    home_region  = local.home_region
    namespace    = local.namespace
    prefix       = local.prefix
    rules_object = "rules.json"
    data_backend = var.data_backend
    buckets = {
      config      = local.data_names.config
      findings    = local.data_names.findings
      history     = local.data_names.history
      audit       = local.admin_enabled ? local.data_names.audit : null
      activity    = local.use_nosql ? local.data_names.activity : null
      table_audit = local.use_nosql ? oci_objectstorage_bucket.table_audit[0].name : null
      code        = oci_objectstorage_bucket.code.name
      custom      = var.enable_custom_checks ? oci_objectstorage_bucket.custom[0].name : null
    }
    schedule = local.functions_enabled && var.activate_ingestion ? { cron = var.schedule_cron, time_zone = var.schedule_time_zone, id = oci_resource_scheduler_schedule.scan[0].id } : null
    connector = local.audit_connector_enabled ? {
      id            = oci_sch_service_connector.audit_events[0].id
      regional_ids  = local.relay_connectors
      source        = "Tenancy Audit in the registered regions"
      filter        = local.audit_filter
      event_names   = local.audit_event_names
      batch_seconds = var.event_batch_seconds
    } : null
    event_rules = local.realtime_enabled ? [for p, r in oci_events_rule.trigger : {
      name = r.display_name, id = r.id, event_types = local.event_rules[p]
    }] : []
    functions = concat(
      local.functions_enabled ? [
        { role = "orchestrator", name = "orchestrator", id = oci_functions_function.orchestrator[0].id, memory_mb = var.orchestrator_memory_mb, timeout_s = var.function_timeout_seconds,
        does = "Plans a run from the rules file and starts one worker per region, resource type and shard", trigger = "Resource Scheduler (${var.schedule_cron} ${var.schedule_time_zone}) and Run now / Scan now" },
        { role = "worker", name = "worker", id = oci_functions_function.worker[0].id, memory_mb = var.worker_memory_mb, timeout_s = var.function_timeout_seconds,
        does = "Lists resources, evaluates rules, records configuration changes and sends notifications", trigger = "Started by the orchestrator" },
      ] : [],
      local.functions_enabled && var.enable_custom_checks ? [
        { role = "custom", name = "custom-checks", id = oci_functions_function.custom[0].id, memory_mb = var.custom_function_memory_mb, timeout_s = 300,
        does = "Runs customer-written checks (OCI SDK only) with a read-only identity, after their SHA-256 is authorized on the Admin screen", trigger = "Called by the worker for authorized custom checks" },
      ] : [],
      local.realtime_enabled ? [
        { role = "event", name = "event", id = oci_functions_function.event[0].id, memory_mb = var.event_memory_mb, timeout_s = var.function_timeout_seconds,
        does = "Reads batches of Audit log entries, records changes to the resource types captured in real time and fires event alerts", trigger = length(local.event_rules) > 0 ? "Events rules and the Audit-log connector" : "OCI Audit through Connector Hub" },
      ] : [],
      local.viewer_enabled ? [
        { role = "api", name = "viewer", id = oci_functions_function.viewer[0].id, memory_mb = var.viewer_memory_mb, timeout_s = var.viewer_timeout_seconds,
        does = "Serves the read-only dashboard data", trigger = "API Gateway /viewer/" },
      ] : [],
      local.admin_enabled ? [
        { role = "admin", name = "admin", id = oci_functions_function.admin[0].id, memory_mb = 512, timeout_s = 60,
        does = "Edits the rules file, records admin activity, suppresses findings and starts runs", trigger = "API Gateway /admin/ (signed-in users)" },
      ] : [],
    )
  }
}

# Customer code for custom checks. The Admin screen uploads here: every upload is a NEW object (<check>__<time>_<hash>.py) and the
# retention rule (same pattern as the history and audit buckets) blocks overwrite and delete, so every version stays for review.
# Nothing runs until its SHA-256 is authorized in rules.json. Console uploads still work and are authorized on the Admin screen.
resource "oci_objectstorage_bucket" "custom" {
  count          = var.enable_custom_checks ? 1 : 0
  compartment_id = var.compartment_ocid
  namespace      = local.namespace
  name           = "${local.prefix}-custom-files"
  access_type    = "NoPublicAccess"
  versioning     = "Disabled"
  freeform_tags  = var.freeform_tags
  defined_tags   = local.use_nosql && length(var.defined_tags) == 0 ? null : var.defined_tags

  retention_rules {
    display_name = "worm-custom-checks"
    duration {
      time_amount = var.custom_retention_days
      time_unit   = "DAYS"
    }
    time_rule_locked = var.custom_lock_time != "" ? var.custom_lock_time : null
  }

  lifecycle {
    prevent_destroy = true

    precondition {
      condition     = var.custom_lock_time == "" ? true : timecmp(var.custom_lock_time, timeadd(timestamp(), "480h")) <= 0
      error_message = "custom_lock_time must be no more than 20 days from now (and OCI requires at least 14 days when the lock is first set)."
    }
  }
}
