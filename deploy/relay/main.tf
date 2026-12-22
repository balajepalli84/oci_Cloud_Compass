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
variable "target_region" {
  type        = string
  description = "Subscribed non-home region for this relay. Keep the same value for the lifetime of this stack."
}
variable "core_registry_bucket" {
  type    = string
  default = "compass-audit-registry"
}
variable "oci_config_profile" {
  type    = string
  default = null
}

# Run Resource Manager in the home region. Only the second provider is remote.
provider "oci" {
  region              = var.region
  config_file_profile = var.oci_config_profile
}
provider "oci" {
  alias               = "target"
  region              = var.target_region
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
  core        = jsondecode(data.oci_objectstorage_object.core.content)
  home_region = one([for r in data.oci_identity_region_subscriptions.current.region_subscriptions : r.region_name if r.is_home_region])
  eligible    = [for r in data.oci_identity_region_subscriptions.current.region_subscriptions : r.region_name if !r.is_home_region && r.state == "READY"]
  settings    = merge(local.core, { archive = terraform_data.release.output })
  compartment = "compartment id ${local.core.compartment_id}"
  policy_name = "${local.core.prefix}-audit-${var.target_region}"
}

resource "terraform_data" "release" {
  input            = module.compass_package.archive_path
  triggers_replace = local.core.digest
  lifecycle {
    precondition {
      condition     = var.region == local.home_region && local.core.home_region == var.region && local.core.tenancy_id == var.tenancy_ocid && contains(local.eligible, var.target_region)
      error_message = "Open the relay stack in the core tenancy home region and select a READY, non-home target region."
    }
    precondition {
      condition     = filesha256(module.compass_package.archive_path) == local.core.digest
      error_message = "Use the regional add-on ZIP from the same GitHub release as the applied Compass core."
    }
  }
}

module "foundation" {
  source    = "./modules/audit_foundation"
  providers = { oci = oci.target }
  region    = var.target_region
  settings  = local.settings
}

resource "oci_identity_policy" "code" {
  compartment_id = local.core.compartment_id
  name           = "${local.policy_name}-code"
  description    = "Regional application reads its own function archive"
  statements     = ["Allow any-user to read objects in ${local.compartment} where all {request.principal.type = 'fnapp', request.principal.id = '${module.foundation.application_id}', target.bucket.name = '${module.foundation.bucket}'}"]
}

# A successful IAM write in the home region can precede enforcement in the target region.
resource "terraform_data" "archive_policy_propagation" {
  triggers_replace = [oci_identity_policy.code.id, oci_identity_policy.code.statements]

  provisioner "local-exec" {
    command = startswith(abspath(path.root), "/") ? "sleep 180" : "powershell -NoProfile -Command Start-Sleep -Seconds 180"
  }
}

module "relay" {
  source       = "./modules/audit_relay"
  providers    = { oci = oci.target }
  settings     = local.settings
  app_id       = module.foundation.application_id
  bucket       = module.foundation.bucket
  archive_name = module.foundation.archive_name
  version_id   = module.foundation.version_id
  depends_on   = [terraform_data.archive_policy_propagation]
}

resource "oci_identity_policy" "delivery" {
  compartment_id = local.core.compartment_id
  name           = "${local.policy_name}-delivery"
  description    = "Regional Audit connector invokes its relay which forwards to the home event handler"
  statements = flatten([for family in ["fn-function", "fn-invocation"] : [
    "Allow any-user to use ${family} in ${local.compartment} where all {request.principal.type = 'serviceconnector', request.principal.compartment.id = '${local.core.compartment_id}', target.function.id = '${module.relay.relay_id}'}",
    "Allow any-user to use ${family} in ${local.compartment} where all {request.principal.type = 'fnfunc', request.principal.id = '${module.relay.relay_id}', target.function.id = '${local.core.event_function_id}'}"
  ]])
}

module "connector" {
  source     = "./modules/audit_connector"
  providers  = { oci = oci.target }
  settings   = local.settings
  region     = var.target_region
  relay_id   = module.relay.relay_id
  depends_on = [oci_identity_policy.delivery]
}

resource "oci_identity_policy" "admin" {
  count          = local.core.admin_id == null ? 0 : 1
  compartment_id = local.core.compartment_id
  name           = "${local.policy_name}-admin"
  description    = "Compass Admin can update the registered remote connector filter"
  statements     = ["Allow any-user to use serviceconnectors in ${local.compartment} where all {request.principal.type = 'fnfunc', request.principal.id = '${local.core.admin_id}', target.serviceconnector.id = '${module.connector.connector_id}', any {request.operation = 'GetServiceConnector', request.operation = 'UpdateServiceConnector'}}"]
}

resource "oci_objectstorage_object" "registration" {
  namespace  = local.core.namespace
  bucket     = var.core_registry_bucket
  object     = "connectors/${var.target_region}/${module.connector.connector_id}"
  content    = var.target_region
  depends_on = [oci_identity_policy.admin]
}

output "audit_connector_id" { value = module.connector.connector_id }
output "audit_source_region" { value = var.target_region }
