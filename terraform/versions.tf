terraform {
  required_version = "~> 1.5.7"
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = "= 9.15.0" # Resource Manager can initialize without the packaged lock file.
    }
  }
}

# NoSQL schema requests share the regional tenancy limit. Retry 429s from
# concurrent workloads and in-place updates, which skip create provisioners.
provider "oci" {
  retry_duration_seconds = 600
  region                 = var.region
  config_file_profile    = var.oci_config_profile
}

# IAM resources (dynamic groups, policies) can only be created in the tenancy home region.
provider "oci" {
  alias               = "home"
  region              = local.home_region
  config_file_profile = var.oci_config_profile
}

variable "oci_config_profile" {
  type        = string
  default     = null
  description = "OCI configuration profile used by both providers. Leave null to use the provider's normal credentials."
}
