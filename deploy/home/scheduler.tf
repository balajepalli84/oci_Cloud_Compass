# Resource Scheduler invokes the orchestrator function (detached) on the CRON schedule.
resource "oci_resource_scheduler_schedule" "scan" {
  count              = local.functions_enabled && var.activate_ingestion ? 1 : 0
  compartment_id     = var.compartment_ocid
  display_name       = "${local.prefix}-scan"
  description        = "Triggers the OCI Config Guard orchestrator"
  action             = "START_RESOURCE"
  recurrence_type    = "CRON"
  recurrence_details = var.schedule_cron
  local_time_zone    = var.schedule_time_zone
  resources {
    id = oci_functions_function.orchestrator[0].id
  }
  freeform_tags = var.freeform_tags

  # After creation, operators maintain timing and activation in Resource Scheduler.
  lifecycle {
    ignore_changes = [recurrence_type, recurrence_details, local_time_zone, time_starts, time_ends, state]
  }
}
