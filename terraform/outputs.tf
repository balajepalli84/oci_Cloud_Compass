output "namespace" {
  value = local.namespace
}

output "history_bucket" {
  description = "WORM bucket holding immutable configuration change records."
  value       = local.data_names.history
}

output "audit_bucket" {
  description = "WORM bucket holding the audit trail of admin screen changes (null when the admin screen is disabled)."
  value       = local.admin_enabled ? local.data_names.audit : null
}

output "bundled_application_sha256" {
  description = "SHA-256 of the stack-managed archive. Individual Function overrides may use different code."
  value       = local.functions_enabled && var.code_object == "" ? local.bundled_release_sha256 : null
}

output "code_bucket" {
  description = "Upload the scanner zip here, then set the code_object variable to the object name."
  value       = oci_objectstorage_bucket.code.name
}

output "config_bucket" {
  value = local.data_names.config
}

output "findings_bucket" {
  value = local.data_names.findings
}

output "nosql_deployment" {
  value = local.use_nosql ? local.deployment_document : null
}

output "default_topic_id" {
  value = oci_ons_notification_topic.default.id
}

output "orchestrator_function_id" {
  value = local.functions_enabled ? oci_functions_function.orchestrator[0].id : null
}

output "worker_function_id" {
  value = local.functions_enabled ? oci_functions_function.worker[0].id : null
}

output "event_function_id" {
  description = "Function that records changes delivered by Connector Hub (null when real-time capture is off)."
  value       = local.realtime_enabled ? oci_functions_function.event[0].id : null
}

output "audit_connector_id" {
  value = local.audit_connector_enabled ? oci_sch_service_connector.audit_events[0].id : null
}

output "realtime_events" {
  description = "Whether near-real-time capture was created, and why not."
  value = (local.realtime_enabled ? "enabled in home region ${local.home_region}: ${length(local.event_rules)} Events rules, ${local.audit_connector_enabled ? "plus the Audit-log connector" : "no Audit-log connector needed"}" :
    !var.enable_realtime_events ? "disabled by enable_realtime_events" :
    !local.functions_enabled ? "off until code_object is set (second apply)" :
  "off: var.region (${var.region}) is not the home region (${local.home_region}); the scan still covers all changes")
}

output "viewer_url" {
  description = "Open this in a browser (null unless enable_viewer is true). The page refreshes itself every 2 minutes."
  value       = local.viewer_enabled ? "${oci_apigateway_deployment.viewer[0].endpoint}/" : null
}

output "admin_url" {
  description = "Open this to sign in and edit rules (null unless enable_admin is true)."
  value       = local.admin_enabled ? "${trimsuffix(oci_apigateway_deployment.admin[0].endpoint, "/")}/" : null
}

output "nosql_deployment_document" {
  description = "Deployment metadata for bootstrapping the isolated NoSQL config table."
  value       = local.use_nosql && var.consolidate_root_iam ? local.deployment_document : null
}
