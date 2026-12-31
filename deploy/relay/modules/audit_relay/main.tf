terraform {
  required_providers {
    oci = { source = "oracle/oci" }
  }
}

variable "settings" {
  type = object({
    home_region       = string
    namespace         = string
    event_function_id = string
    invoke_endpoint   = string
  })
}
variable "app_id" { type = string }
variable "bucket" { type = string }
variable "archive_name" { type = string }
variable "version_id" { type = string }
resource "oci_functions_function" "relay" {
  application_id     = var.app_id
  display_name       = "audit-relay"
  memory_in_mbs      = 256
  timeout_in_seconds = 300
  config = {
    FN_ROLE               = "audit-relay"
    EVENT_HOME_REGION     = var.settings.home_region
    EVENT_FUNCTION_ID     = var.settings.event_function_id
    EVENT_INVOKE_ENDPOINT = var.settings.invoke_endpoint
  }
  source_details {
    source_type = "ARCHIVE"
    handler     = "func.handler"
    archive_source_details {
      archive_source_type = "OBJECT_STORAGE_ARCHIVE"
      namespace           = var.settings.namespace
      bucket              = var.bucket
      object              = var.archive_name
      object_version_id   = var.version_id
    }
    runtime_config {
      runtime_config_type    = "FUNCTION_UPDATE"
      functions_runtime_name = "python312.ol9"
    }
  }
}

output "relay_id" { value = oci_functions_function.relay.id }
