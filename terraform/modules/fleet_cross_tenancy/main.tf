terraform {
  required_version = "~> 1.5.7"
  required_providers {
    oci = { source = "oracle/oci", version = "~> 9.15.0" }
  }
}

variable "side" {
  description = "Tenancy in which the policy is created. Authenticate the OCI provider to that tenancy's home region."
  type        = string
  validation {
    condition     = contains(["source", "master"], var.side)
    error_message = "Use source for the Endorse policy or master for the Admit policy."
  }
}

variable "publisher" {
  description = "One Fleet exporter Function and its dedicated central NoSQL landing table."
  type = object({
    source_tenancy_ocid     = string
    exporter_function_ocid  = string
    master_tenancy_ocid     = string
    master_compartment_ocid = string
    landing_table_ocid      = string
  })
  validation {
    condition = alltrue([
      can(regex("^ocid1[.]tenancy[.][a-z0-9-]+[.][.][a-z0-9]+$", var.publisher.source_tenancy_ocid)),
      can(regex("^ocid1[.]tenancy[.][a-z0-9-]+[.][.][a-z0-9]+$", var.publisher.master_tenancy_ocid)),
      can(regex("^ocid1[.]compartment[.][a-z0-9-]+[.][.][a-z0-9]+$", var.publisher.master_compartment_ocid)),
      can(regex("^ocid1[.]fnfunc[.][a-z0-9-]+[.][a-z0-9-]+[.][a-z0-9]+$", var.publisher.exporter_function_ocid)),
      can(regex("^ocid1[.]nosqltable[.][a-z0-9-]+[.][a-z0-9-]+[.][a-z0-9]+$", var.publisher.landing_table_ocid)),
      var.publisher.source_tenancy_ocid != var.publisher.master_tenancy_ocid
    ])
    error_message = "Provide distinct source and master tenancy OCIDs, a Function OCID, a master compartment OCID, and a NoSQL table OCID."
  }
}

locals {
  publisher          = var.publisher
  landing_table_name = "compass_fleet_inbox_${substr(sha256(local.publisher.source_tenancy_ocid), 0, 16)}"
  # The NoSQL use verb also includes reads. Filter both grants to UpdateRow.
  write_row = join(", ", [
    "request.principal.type = 'fnfunc'",
    "request.principal.id = '${local.publisher.exporter_function_ocid}'",
    "target.nosql-table.id = '${local.publisher.landing_table_ocid}'",
    "target.nosql-table.name = '${local.landing_table_name}'",
    "request.permission = 'NOSQL_ROWS_INSERT'",
    "request.operation = 'UpdateRow'"
  ])
  statements = {
    source = [
      "Define tenancy FleetMaster as ${local.publisher.master_tenancy_ocid}",
      "Endorse any-user to use nosql-rows in tenancy FleetMaster where all {${local.write_row}}"
    ]
    master = [
      "Define tenancy FleetSource as ${local.publisher.source_tenancy_ocid}",
      "Admit any-user of tenancy FleetSource to use nosql-rows in compartment id ${local.publisher.master_compartment_ocid} where all {${local.write_row}}"
    ]
  }
  publisher_ref = substr(sha256("${local.publisher.source_tenancy_ocid}/${local.publisher.landing_table_ocid}"), 0, 16)
}

resource "oci_identity_policy" "publisher" {
  compartment_id = var.side == "source" ? local.publisher.source_tenancy_ocid : local.publisher.master_tenancy_ocid
  name           = "compass-fleet-${var.side}-${local.publisher_ref}"
  description    = "Allow one Compass exporter to submit reports to its dedicated NoSQL landing table"
  statements     = local.statements[var.side]
}

output "statements" {
  description = "Statements attached to the selected tenancy's root."
  value       = local.statements[var.side]
}

output "landing_table_name" {
  description = "Required table name derived from the source tenancy OCID."
  value       = local.landing_table_name
}
