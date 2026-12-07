# Applied only to the Resource Manager package.
terraform {
  required_version = "~> 1.5.7"
  required_providers {
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6.0"
    }
  }
}

variable "name_prefix" {
  default = "compass"
}

variable "data_backend" {
  default = "nosql"
}

variable "enable_v3_tables" {
  default = true
}

variable "v3_dual_write" {
  default = true
}

variable "v3_read" {
  default = true
}

variable "enable_page_stores" {
  default = true
}

variable "read_page_stores" {
  default = true
}

variable "nosql_indexed_history" {
  default = true
}

variable "nosql_indexed_history_ready" {
  default = true
}

variable "enable_viewer" {
  default = true
}

variable "enable_admin" {
  default = true
}

variable "admin_domain_wide_access" {
  default = true
}

variable "enable_admin_audit_alerts" {
  default = true
}

variable "custom_policy_management" {
  default = false
}

variable "activate_ingestion" {
  default = false
}

locals {
  # Preserve home-region bucket names and isolate page storage for non-home deployments.
  page_doc_prefix = local.home_region == var.region ? "compass-page-${substr(var.compartment_ocid, -8, 8)}" : "${local.prefix}-${var.region}-page-${substr(var.compartment_ocid, -8, 8)}"

  # A custom deployment prefix also isolates both families of NoSQL tables.
  v3_prefix             = var.v3_table_prefix == "compass_v3" ? "${replace(local.prefix, "-", "_")}_v3" : var.v3_table_prefix
  page_prefix           = var.page_table_prefix == "compass_page" ? "${replace(local.prefix, "-", "_")}_page" : var.page_table_prefix
  v3_cursor_signing_key = var.v3_cursor_key != "" ? var.v3_cursor_key : random_password.cursor_signing_key.result
}

provider "oci" {
  retries_config_file = "${path.module}/oci-retries.json"
}
