variable "finops_table_name" {
  type        = string
  default     = "FinOpsDashboardFiles"
  description = "Cost table used by Compass. Existing deployments use FinOpsDashboardFiles. Use FinOpsCharges for a new table."
  validation {
    condition     = can(regex("^[A-Za-z][A-Za-z0-9_]{0,254}$", var.finops_table_name))
    error_message = "Use a table name beginning with a letter and containing letters, digits or underscores."
  }
}

variable "finops_charge_storage" {
  type        = string
  default     = "rolling"
  description = "Choose nosql to read charge blocks directly or rolling to use existing weekly bucket caches."
  validation {
    condition     = contains(["nosql", "rolling"], var.finops_charge_storage)
    error_message = "Choose nosql or rolling."
  }
}

variable "create_finops_table" {
  type        = bool
  default     = false
  description = "Provision a new cost table in the selected FinOps data compartment. Existing tables should be migrated before switching readers."
}

resource "oci_nosql_table" "finops_charges" {
  count          = var.create_finops_table ? 1 : 0
  compartment_id = local.finops_data_compartment
  name           = var.finops_table_name
  ddl_statement  = "CREATE TABLE ${var.finops_table_name} (period STRING, fileKey STRING, chunk INTEGER, payload STRING, latest STRING, PRIMARY KEY (SHARD(period), fileKey, chunk))"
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
