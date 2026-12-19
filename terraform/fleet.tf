variable "fleet_mode" {
  type    = string
  default = "off"
  validation {
    condition     = contains(["off", "master", "source"], var.fleet_mode)
    error_message = "Choose off, master or source."
  }
}
variable "fleet_source_endpoint" {
  type    = string
  default = ""
}
variable "fleet_domain" {
  type    = string
  default = ""
}
variable "fleet_publisher_secret_id" {
  description = "Existing publisher Vault secret OCID in the source Compass compartment."
  type        = string
  default     = ""
  nullable    = false
}
variable "fleet_client_id" {
  description = "Publisher client ID issued by the master Identity Domain."
  type        = string
  default     = ""
  nullable    = false
  validation {
    condition     = var.fleet_client_id == "" || can(regex("^[A-Za-z0-9._-]{1,48}$", var.fleet_client_id))
    error_message = "Use the master-issued OAuth Client ID with up to 48 ASCII letters, digits, periods, underscores, or hyphens."
  }
}
variable "fleet_client_secret" {
  description = "Publisher client secret issued by the master Identity Domain. Terraform state can retain this value."
  type        = string
  default     = ""
  nullable    = false
  sensitive   = true
}
variable "fleet_publisher_vault_id" {
  description = "Optional source Vault OCID. Leave both Vault and key empty to reuse the stack's configured Compass Vault and key."
  type        = string
  default     = ""
  nullable    = false
}
variable "fleet_publisher_key_id" {
  description = "Enabled AES key OCID in fleet_publisher_vault_id."
  type        = string
  default     = ""
  nullable    = false
}
variable "fleet_audience" {
  type    = string
  default = "urn:compass:fleet"
}
variable "fleet_scope" {
  type    = string
  default = "urn:compass:fleet:publish"
}
variable "fleet_issuer" {
  type    = string
  default = "https://identity.oraclecloud.com/"
}
locals {
  fleet_master  = var.fleet_mode == "master"
  fleet_enabled = var.fleet_mode != "off"
  fleet_prefix  = "compass_fleet"
  fleet_domain  = trimsuffix(var.fleet_domain != "" ? var.fleet_domain : local.admin_login_domain, "/")
  fleet_defs = {
    registry = "publisher STRING, source STRING, info JSON, PRIMARY KEY(publisher)"
    runs     = "sid STRING, source STRING, run STRING, checksum STRING, received STRING, report JSON, PRIMARY KEY(SHARD(sid), run)"
    daily    = "cycle STRING, sid STRING, source STRING, latest JSON, complete JSON, PRIMARY KEY(SHARD(cycle), sid)"
  }
  fleet_source_env      = local.fleet_enabled ? { FLEET_SOURCE = "1" } : {}
  fleet_master_env      = local.fleet_master ? { FLEET_PREFIX = local.fleet_prefix } : {}
  fleet_existing_secret = var.fleet_publisher_secret_id != ""
  fleet_secret_id       = local.fleet_existing_secret ? var.fleet_publisher_secret_id : try(oci_vault_secret.fleet_publisher[0].id, "")
  fleet_vault_id        = var.fleet_publisher_vault_id != "" ? var.fleet_publisher_vault_id : local.admin_vault_id
  fleet_key_id = var.fleet_publisher_vault_id != "" ? var.fleet_publisher_key_id : (
    var.admin_key_id != "" ? var.admin_key_id : try(oci_kms_key.admin[0].id, "")
  )
}
resource "terraform_data" "fleet_settings" {
  count = local.fleet_enabled ? 1 : 0
  lifecycle {
    precondition {
      condition     = local.functions_enabled && local.use_nosql && (!local.fleet_master || local.admin_enabled)
      error_message = "Fleet requires Compass Functions and NoSQL. Master also requires signed-in Admin."
    }
    precondition {
      condition = local.fleet_master || (
        can(regex("^https://[^/?#]+/fleet-ingest/v1/reports$", var.fleet_source_endpoint)) &&
        can(regex("^https://[^/?#]+/?$", var.fleet_domain))
      )
      error_message = "Source requires the master HTTPS report endpoint and Identity Domain URL."
    }
    precondition {
      condition = local.fleet_master || (
        local.fleet_existing_secret
        ? startswith(var.fleet_publisher_secret_id, "ocid1.vaultsecret.") && var.fleet_client_id == "" && var.fleet_client_secret == ""
        : var.fleet_client_id != "" && trimspace(var.fleet_client_secret) != ""
      )
      error_message = "Source requires either an existing Fleet publisher Vault secret OCID or both master-issued client credentials."
    }
  }
}
resource "oci_vault_secret" "fleet_publisher" {
  count          = var.fleet_mode == "source" && !local.fleet_existing_secret ? 1 : 0
  compartment_id = var.compartment_ocid
  vault_id       = local.fleet_vault_id
  key_id         = local.fleet_key_id
  secret_name    = "${local.prefix}-fleet-publisher"
  description    = "Credentials for publishing Compass reports to the Fleet master"
  freeform_tags  = var.freeform_tags
  secret_content {
    content_type = "BASE64"
    content = base64encode(jsonencode({
      client_id     = var.fleet_client_id
      client_secret = var.fleet_client_secret
    }))
  }
  depends_on = [terraform_data.fleet_settings]
  lifecycle {
    precondition {
      condition = (var.fleet_publisher_vault_id == "") == (var.fleet_publisher_key_id == "") && (
        can(regex("^ocid1[.]vault[.]", local.fleet_vault_id)) && can(regex("^ocid1[.]key[.]", local.fleet_key_id))
      )
      error_message = "Provide a source Vault and its enabled AES key, or leave both fields empty to use the configured Compass Vault and key."
    }
  }
}
resource "oci_nosql_table" "fleet" {
  for_each       = local.fleet_master ? local.fleet_defs : {}
  compartment_id = var.compartment_ocid
  name           = "${local.fleet_prefix}_${each.key}"
  ddl_statement  = "CREATE TABLE IF NOT EXISTS ${local.fleet_prefix}_${each.key} (${each.value})${each.key == "registry" ? "" : " USING TTL 90 DAYS"}"
  table_limits {
    capacity_mode      = "PROVISIONED"
    max_read_units     = 50
    max_write_units    = 50
    max_storage_in_gbs = each.key == "runs" ? 10 : 1
  }
  lifecycle { prevent_destroy = true }
  provisioner "local-exec" {
    command    = "sleep 16"
    on_failure = continue
  }
}
resource "oci_functions_function" "fleet" {
  for_each           = toset(local.fleet_master ? ["export", "ingest"] : local.fleet_enabled ? ["export"] : [])
  application_id     = oci_functions_application.app.id
  display_name       = "${local.prefix}-fleet-${each.key}"
  memory_in_mbs      = 512
  timeout_in_seconds = each.key == "export" ? 300 : 60
  config = merge(each.key == "export" ? local.common_config : {}, local.fleet_master_env, {
    FN_ROLE          = "fleet_${each.key}"
    DATA_COMPARTMENT = var.compartment_ocid
    FLEET_DOMAIN     = local.fleet_domain
    FLEET_AUDIENCE   = var.fleet_audience
    FLEET_SCOPE      = var.fleet_scope
  }, each.key == "export" && !local.fleet_master ? { FLEET_ENDPOINT = var.fleet_source_endpoint, FLEET_SECRET = local.fleet_secret_id } : {})
  source_details {
    source_type = "ARCHIVE"
    handler     = "func.handler"
    archive_source_details {
      archive_source_type = "OBJECT_STORAGE_ARCHIVE"
      namespace           = local.namespace
      bucket              = oci_objectstorage_bucket.code.name
      object              = local.application_code_object
      object_version_id   = local.bundled_version_id
    }
    runtime_config {
      runtime_config_type          = var.runtime_update_mode
      functions_runtime_name       = var.python_runtime
      functions_runtime_version_id = var.python_runtime_version_id != "" ? var.python_runtime_version_id : null
    }
  }
  depends_on = [oci_identity_policy.code_read, terraform_data.fleet_settings]
}
resource "oci_resource_scheduler_schedule" "fleet" {
  count              = local.fleet_enabled && var.activate_ingestion ? 1 : 0
  compartment_id     = var.compartment_ocid
  display_name       = "${local.prefix}-fleet-delivery"
  action             = "START_RESOURCE"
  recurrence_type    = "CRON"
  recurrence_details = "${parseint(substr(sha256(var.tenancy_ocid), 0, 4), 16) % 60} * * * *"
  local_time_zone    = "UTC"
  resources { id = oci_functions_function.fleet["export"].id }
}
resource "oci_identity_policy" "fleet" {
  provider       = oci.home
  count          = local.fleet_enabled && var.create_iam ? 1 : 0
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-fleet"
  description    = "Fleet delivery and central admin reads"
  statements = concat([
    "Allow any-user to use nosql-rows in ${local.comp_ref} where all {request.principal.type='fnfunc', request.principal.id='${oci_functions_function.fleet["export"].id}', target.nosql-table.name='${local.data_names.findings}'}"
    ], local.fleet_master ? flatten([for role, id in { admin = oci_functions_function.admin[0].id, ingest = oci_functions_function.fleet["ingest"].id, export = oci_functions_function.fleet["export"].id } : [
      for name, table in oci_nosql_table.fleet : "Allow any-user to ${role == "admin" || name == "registry" ? "read" : "use"} nosql-rows in ${local.comp_ref} where all {request.principal.type='fnfunc', request.principal.id='${id}', target.nosql-table.name='${table.name}'}"
    ]]) : [
    "Allow any-user to read secret-bundles in ${local.comp_ref} where all {request.principal.type='fnfunc', request.principal.id='${oci_functions_function.fleet["export"].id}', target.secret.id='${local.fleet_secret_id}'}"
    ], local.fleet_master ? [
    "Allow any-user to use fn-invocation in ${local.comp_ref} where all {request.principal.type='ApiGateway', request.principal.id='${oci_apigateway_gateway.viewer[0].id}', target.function.id='${oci_functions_function.fleet["ingest"].id}'}"
    ] : [], flatten([for schedule in oci_resource_scheduler_schedule.fleet : [
      for verb in ["read fn-function", "use fn-invocation"] : "Allow any-user to ${verb} in ${local.comp_ref} where all {request.principal.type='resourceschedule', request.principal.id='${schedule.id}', target.function.id='${oci_functions_function.fleet["export"].id}'}"
  ]]))
}
resource "oci_apigateway_deployment" "fleet" {
  count          = local.fleet_master ? 1 : 0
  gateway_id     = oci_apigateway_gateway.viewer[0].id
  compartment_id = var.compartment_ocid
  display_name   = "${local.prefix}-fleet-ingest"
  path_prefix    = "/fleet-ingest"
  specification {
    request_policies {
      authentication {
        type              = "JWT_AUTHENTICATION"
        token_header      = "Authorization"
        token_auth_scheme = "Bearer"
        issuers           = [var.fleet_issuer]
        audiences         = [var.fleet_audience]
        public_keys {
          type = "REMOTE_JWKS"
          uri  = "${local.fleet_domain}/admin/v1/SigningCert/jwk"
        }
      }
    }
    routes {
      path    = "/v1/reports"
      methods = ["POST"]
      request_policies {
        header_transformations {
          set_headers {
            items {
              name      = "X-Compass-Publisher-Token"
              values    = ["$${request.headers[Authorization]}"]
              if_exists = "OVERWRITE"
            }
          }
        }
      }
      backend {
        type        = "ORACLE_FUNCTIONS_BACKEND"
        function_id = oci_functions_function.fleet["ingest"].id
      }
    }
  }
  depends_on = [oci_identity_policy.fleet]
}
output "fleet_ingest_url" {
  value = local.fleet_master ? "https://${local.admin_host}/fleet-ingest/v1/reports" : null
}
