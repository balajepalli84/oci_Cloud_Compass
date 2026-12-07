terraform {
  required_version = ">= 1.7.0" # removed blocks (cis_retired.tf)
  required_providers {
    oci = {
      source = "oracle/oci" # needs a provider recent enough for oci_resource_scheduler_schedule
    }
  }
}

provider "oci" {
  region              = var.region
  config_file_profile = var.oci_config_profile
}

# IAM resources (dynamic groups, policies) can only be created in the tenancy home region.
provider "oci" {
  alias               = "home"
  region              = var.home_region != "" ? var.home_region : var.region
  config_file_profile = var.oci_config_profile
}

variable "oci_config_profile" {
  type        = string
  default     = null
  description = "OCI configuration profile used by both providers. Leave null to use the provider's normal credentials."
}
