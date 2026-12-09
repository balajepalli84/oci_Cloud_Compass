data "oci_objectstorage_namespace" "ns" {
  compartment_id = var.tenancy_ocid
}

# Query through the deployment provider before configuring the home-region provider.
data "oci_identity_region_subscriptions" "compass" {
  tenancy_id = var.tenancy_ocid
}

locals {
  prefix                  = var.name_prefix
  namespace               = data.oci_objectstorage_namespace.ns.namespace
  functions_enabled       = var.deploy_application
  application_code_object = var.code_object != "" ? var.code_object : try(oci_objectstorage_object.bundled_release[0].object, "")
  home_region             = var.home_region != "" ? var.home_region : one([for r in data.oci_identity_region_subscriptions.compass.region_subscriptions : r.region_name if r.is_home_region])

  # Near-real-time capture needs the event function, which must run in the home region: Audit is
  # regional and IAM events (users, groups) are only logged there.
  realtime_enabled = (local.functions_enabled && var.enable_realtime_events
  && local.home_region == var.region)

  # Event triggers come from events.json, generated from the code's own table (scripts/gen_event_triggers.py), so the
  # list here can never drift from what the function understands.
  event_triggers = jsondecode(file("${path.module}/events.json")).triggers
  # One OCI Events rule per trigger that the Events service publishes under a known event type.
  event_rule_triggers = var.enable_event_rules && !local.use_nosql ? { for t in local.event_triggers : t.operation => t if t.via == "events" } : {}
  # Every event type goes into ONE Events rule (an eventType list may mix services). Only if the list grows past
  # max_event_types_per_rule is it split into further rules, so the rule count stays as low as possible.
  event_types_all = sort(distinct(concat([for t in values(local.event_rule_triggers) : t.event_type], var.enable_event_rules && !local.use_nosql ? var.extra_event_types : [])))
  event_rules = { for i in range(ceil(length(local.event_types_all) / var.max_event_types_per_rule)) :
  (i == 0 ? "events" : "events-${i + 1}") => slice(local.event_types_all, i * var.max_event_types_per_rule, min(length(local.event_types_all), (i + 1) * var.max_event_types_per_rule)) }
  # Everything else, and every Audit-log alert in the rules file, arrives through the Audit-log connector, filtered to the
  # exact event names (data.eventName) so the function is not woken for the rest of the Audit log.
  audit_names_triggers = [for t in local.event_triggers : t.audit_event_name if t.via == "audit" || !var.enable_event_rules || local.use_nosql]
  audit_names_alerts = flatten([for w in try(local.rules_document.change_tracking.watch, []) :
    try(w.audit_event_name, "") != "" ? [w.audit_event_name] :
    [for e in try(w.audit_events, []) : element(split(".", e), length(split(".", e)) - 1)]
  ])
  audit_event_names       = distinct(concat(local.audit_names_triggers, local.audit_names_alerts, jsondecode(file("${path.module}/audit_detection_operations.json")), var.extra_audit_event_names))
  audit_filter            = join(" or ", concat([for n in local.audit_event_names : "data.eventName='${n}'"], [for op in ["create", "update", "delete", "activated", "deactivated"] : "data.additionalDetails.eventId='admin.app.${op}.success'"], [for id in keys(jsondecode(file("${path.module}/../function/guard/domain_audit_events.json"))) : "data.additionalDetails.eventId='${id}'"], ["data.additionalDetails.eventId='admin.appclientsecretregenerator.create.success'", "data.request.path='*AppClientSecretRegenerator*'"]))
  audit_connector_enabled = local.realtime_enabled && var.activate_ingestion && length(local.audit_event_names) > 0

  # Fails at plan time when the rules file is not valid JSON.
  rules_document = jsondecode(file(var.rules_file))
}
