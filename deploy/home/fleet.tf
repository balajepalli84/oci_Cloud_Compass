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
  type    = string
  default = ""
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
  fleet_source_env = local.fleet_enabled ? { FLEET_SOURCE = "1" } : {}
  fleet_master_env = local.fleet_master ? { FLEET_PREFIX = local.fleet_prefix } : {}
}
resource "terraform_data" "fleet_settings" {
  count = local.fleet_enabled ? 1 : 0
  lifecycle {
    precondition {
      condition = local.functions_enabled && local.use_nosql && (local.fleet_master ? local.admin_enabled : (
        can(regex("^https://[^/?#]+/fleet-ingest/v1/reports$", var.fleet_source_endpoint)) &&
      can(regex("^https://[^/?#]+/?$", var.fleet_domain)) && startswith(var.fleet_publisher_secret_id, "ocid1.vaultsecret.")))
      error_message = "Fleet requires Compass Functions and NoSQL. Master requires signed-in Admin. Source requires the master HTTPS endpoint, issuer domain and a local Vault publisher secret."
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
  }, each.key == "export" && !local.fleet_master ? { FLEET_ENDPOINT = var.fleet_source_endpoint, FLEET_SECRET = var.fleet_publisher_secret_id } : {})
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
    "Allow any-user to read secret-bundles in ${local.comp_ref} where all {request.principal.type='fnfunc', request.principal.id='${oci_functions_function.fleet["export"].id}', target.secret.id='${var.fleet_publisher_secret_id}'}"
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
