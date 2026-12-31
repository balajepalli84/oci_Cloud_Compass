terraform {
  required_providers {
    oci = { source = "oracle/oci" }
  }
}

variable "region" { type = string }
variable "settings" {
  type = object({
    prefix         = string
    home_region    = string
    compartment_id = string
    tenancy_id     = string
    filter         = string
    batch_kbs      = number
    batch_seconds  = number
    tags           = map(string)
  })
}
variable "relay_id" { type = string }
locals {
  name = "${var.settings.prefix}-audit-${var.region}"
  tags = merge(var.settings.tags, { component = "regional-audit" })
}

resource "oci_sch_service_connector" "audit" {
  compartment_id = var.settings.compartment_id
  display_name   = local.name
  description    = "Forwards this region's selected Audit records to the Compass relay"
  source {
    kind = "logging"
    log_sources {
      compartment_id = var.settings.tenancy_id
      log_group_id   = "_Audit_Include_Subcompartment"
    }
  }
  tasks {
    kind      = "logRule"
    condition = var.settings.filter
  }
  target {
    kind              = "functions"
    function_id       = var.relay_id
    batch_size_in_kbs = var.settings.batch_kbs
    batch_time_in_sec = var.settings.batch_seconds
  }
  freeform_tags = local.tags
  lifecycle {
    precondition {
      condition     = var.region != var.settings.home_region
      error_message = "Use the existing Compass connector in the home region."
    }
  }
}

output "connector_id" { value = oci_sch_service_connector.audit.id }
