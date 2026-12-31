terraform {
  required_version = "~> 1.5.7"
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = "= 9.15.0"
    }
  }
}

variable "tenancy_ocid" { type = string }
variable "region" { type = string }
variable "core_registry_bucket" {
  type    = string
  default = "compass-audit-registry"
}
variable "target_regions" {
  type        = list(string)
  default     = []
  description = "Optional non-home region identifiers. Empty selects every READY non-home subscription."
}
variable "oci_config_profile" {
  type    = string
  default = null
}
provider "oci" {
  region              = var.region
  config_file_profile = var.oci_config_profile
}

data "oci_identity_region_subscriptions" "current" { tenancy_id = var.tenancy_ocid }
data "oci_objectstorage_namespace" "current" { compartment_id = var.tenancy_ocid }
data "oci_objectstorage_object" "core" {
  namespace = data.oci_objectstorage_namespace.current.namespace
  bucket    = var.core_registry_bucket
  object    = "core.json"
}
locals {
  core      = jsondecode(data.oci_objectstorage_object.core.content)
  ready     = toset([for r in data.oci_identity_region_subscriptions.current.region_subscriptions : r.region_name if !r.is_home_region && r.state == "READY"])
  requested = toset(compact([for r in var.target_regions : trimspace(r)]))
  regions   = sort(tolist(length(local.requested) == 0 ? local.ready : local.requested))
  release   = jsondecode(file("${path.module}/release.json"))
  child     = lookup(local.release.children, local.core.digest, { revision = "", zip = "" })
}

# Bucket names are unique within an Object Storage namespace. Only one parent
# stack per core can acquire this name. Resource Manager locks that stack's jobs.
resource "oci_objectstorage_bucket" "coordinator" {
  namespace      = local.core.namespace
  compartment_id = local.core.compartment_id
  name           = "${local.core.prefix}-audit-rollout"
  access_type    = "NoPublicAccess"
  freeform_tags  = merge(local.core.tags, { component = "regional-audit-rollout" })
  lifecycle {
    precondition {
      condition     = var.region == local.core.home_region && local.core.tenancy_id == var.tenancy_ocid && length(setsubtract(local.requested, local.ready)) == 0
      error_message = "Run in the core tenancy home region. Requested targets must be READY non-home subscriptions."
    }
    precondition {
      condition     = local.child.revision != ""
      error_message = "Apply the matching home core release to your existing home stack before running this rollout."
    }
  }
}

resource "terraform_data" "rollout" {
  triggers_replace = [oci_objectstorage_bucket.coordinator.id, local.regions, local.release, var.core_registry_bucket]
  provisioner "local-exec" {
    working_dir = path.module
    command     = "python3 rollout.py"
    environment = {
      COMPASS_ROLLOUT_SETTINGS = jsonencode({
        regions     = local.regions, region = var.region, tenancy = var.tenancy_ocid,
        compartment = local.core.compartment_id, namespace = local.core.namespace,
        bucket      = var.core_registry_bucket, profile = var.oci_config_profile, release = local.child.revision, child_zip = local.child.zip
      })
    }
  }
}

output "audit_rollout_regions" {
  value       = local.regions
  description = "Ordered list of target regions. Apply runs one regional child job at a time."
}
