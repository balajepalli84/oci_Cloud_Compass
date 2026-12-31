# Hosted history viewer: API Gateway -> `viewer` function (FN_ROLE=api) -> findings and history buckets.
# One URL serves both the page and its read-only API, so the browser needs no CORS and no keys.
# The public deployment redirects to the signed-in portal. Both Functions verify identity.

locals {
  viewer_enabled   = var.enable_viewer && local.functions_enabled
  viewer_own_net   = local.viewer_enabled && var.viewer_subnet_id == ""
  viewer_subnet_id = var.viewer_subnet_id != "" ? var.viewer_subnet_id : try(oci_core_subnet.viewer[0].id, "")
  admin_enabled    = var.enable_admin && local.viewer_enabled
  # Shown to the open viewer so it can link to the signed-in admin page.
  admin_config = local.admin_enabled ? { ADMIN_ENABLED = "true", ADMIN_URL = "/admin/" } : {}
}

# A separate small VCN with one public subnet for the gateway (the function VCN stays private and untouched).
resource "oci_core_vcn" "viewer" {
  count          = local.viewer_own_net ? 1 : 0
  compartment_id = var.compartment_ocid
  display_name   = "${local.prefix}-viewer-vcn"
  cidr_blocks    = [var.viewer_vcn_cidr]
  dns_label      = substr("${replace(local.prefix, "-", "")}v", 0, 15)
  freeform_tags  = var.freeform_tags
}

resource "oci_core_internet_gateway" "viewer" {
  count          = local.viewer_own_net ? 1 : 0
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.viewer[0].id
  display_name   = "${local.prefix}-viewer-igw"
  freeform_tags  = var.freeform_tags
}

resource "oci_core_route_table" "viewer" {
  count          = local.viewer_own_net ? 1 : 0
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.viewer[0].id
  display_name   = "${local.prefix}-viewer-rt"
  route_rules {
    destination       = "0.0.0.0/0"
    destination_type  = "CIDR_BLOCK"
    network_entity_id = oci_core_internet_gateway.viewer[0].id
  }
  freeform_tags = var.freeform_tags
}

resource "oci_core_security_list" "viewer" {
  count          = local.viewer_own_net ? 1 : 0
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.viewer[0].id
  display_name   = "${local.prefix}-viewer-sl"
  egress_security_rules {
    destination = "0.0.0.0/0"
    protocol    = "all"
  }
  ingress_security_rules {
    source   = var.viewer_allowed_cidr
    protocol = "6"
    tcp_options {
      min = 443
      max = 443
    }
  }
  freeform_tags = var.freeform_tags
}

resource "oci_core_subnet" "viewer" {
  count                      = local.viewer_own_net ? 1 : 0
  compartment_id             = var.compartment_ocid
  vcn_id                     = oci_core_vcn.viewer[0].id
  display_name               = "${local.prefix}-viewer-subnet"
  cidr_block                 = var.viewer_vcn_cidr
  prohibit_public_ip_on_vnic = false
  route_table_id             = oci_core_route_table.viewer[0].id
  security_list_ids          = [oci_core_security_list.viewer[0].id]
  dns_label                  = "gw"
  freeform_tags              = var.freeform_tags
}

variable "viewer_code_object" {
  type        = string
  default     = ""
  description = "Optional archive for a Viewer-only release. Defaults to the shared code archive."
}

variable "admin_code_object" {
  type        = string
  default     = ""
  description = "Optional archive for the Admin API. Defaults to the shared code archive."
}

variable "finops_dashboard_url" {
  type        = string
  default     = ""
  description = "HTTPS URL of the authenticated FinOps dashboard linked from Config Guard."
  validation {
    condition     = var.finops_dashboard_url == "" || can(regex("^https://[^/?#[:space:]]+(/[^[:space:]]*)?$", var.finops_dashboard_url))
    error_message = "The FinOps dashboard URL must be an absolute HTTPS URL."
  }
}

resource "oci_functions_function" "viewer" {
  count              = local.viewer_enabled ? 1 : 0
  application_id     = oci_functions_application.app.id
  display_name       = "viewer"
  memory_in_mbs      = var.viewer_memory_mb
  timeout_in_seconds = var.viewer_timeout_seconds
  config = merge(local.common_config, local.admin_config, {
    FN_ROLE                 = "api"
    OVERVIEW_DIRECT_JSON    = tostring(local.overview_direct)
    FINOPS_DIRECT_JSON      = tostring(local.finops_snapshot_routes)
    COMPASS_OIDC_DOMAIN     = local.admin_login_domain
    COMPASS_OIDC_AUDIENCE   = local.admin_client_id
    COMPASS_PORTAL_GROUP    = local.portal_group
    COMPASS_PORTAL_GROUP_ID = local.portal_group_id
    COMPASS_DOMAIN_WIDE     = tostring(local.admin_domain_access)
    COMPASS_ADMIN_GROUP     = try(oci_identity_domains_group.compass_admins[0].display_name, "")
    COMPASS_ADMIN_GROUP_ID  = try(oci_identity_domains_group.compass_admins[0].id, "")
    USE_AUDIT               = "false"
    FINOPS_SHARED_SESSION   = tostring(local.admin_domain_access && (var.finops_web_bucket != "" || local.focus_reader))
    },
    local.use_nosql ? { NOSQL_CURRENT_FINDINGS_READY = tostring(var.nosql_current_findings_ready) } : {},
  local.v3_read_env)
  freeform_tags = var.freeform_tags

  source_details {
    source_type = "ARCHIVE"
    handler     = local.source_details.handler
    archive_source_details {
      archive_source_type = "OBJECT_STORAGE_ARCHIVE"
      namespace           = local.namespace
      bucket              = oci_objectstorage_bucket.code.name
      object              = coalesce(var.viewer_code_object, local.application_code_object)
      object_version_id   = var.viewer_code_object == "" ? local.bundled_version_id : null
    }
    runtime_config {
      runtime_config_type          = var.runtime_update_mode
      functions_runtime_name       = var.python_runtime
      functions_runtime_version_id = var.python_runtime_version_id != "" ? var.python_runtime_version_id : null
    }
  }

  depends_on = [oci_identity_policy.code_read]
}

# Admin API: the only function with write access (config bucket + audit bucket). Reached only through the
# signed-in /api/admin routes of the admin deployment (admin_auth.tf).
resource "oci_functions_function" "admin" {
  count              = local.admin_enabled ? 1 : 0
  application_id     = oci_functions_application.app.id
  display_name       = "admin"
  memory_in_mbs      = 512
  timeout_in_seconds = 60
  config = merge(local.common_config, local.fleet_master_env, {
    FN_ROLE                      = "admin"
    COMPASS_OIDC_DOMAIN          = local.admin_login_domain
    COMPASS_OIDC_AUDIENCE        = local.admin_client_id
    COMPASS_PORTAL_GROUP         = local.portal_group
    COMPASS_PORTAL_GROUP_ID      = local.portal_group_id
    COMPASS_DOMAIN_WIDE          = tostring(local.admin_domain_access)
    COMPASS_ADMIN_GROUP          = try(oci_identity_domains_group.compass_admins[0].display_name, "")
    COMPASS_ADMIN_GROUP_ID       = try(oci_identity_domains_group.compass_admins[0].id, "")
    FINOPS_NAMESPACE             = local.namespace
    VALIDATOR_REPORT_BUCKET      = local.focus_reader ? oci_objectstorage_bucket.validator_reports[0].name : ""
    FINOPS_WEB_BUCKET            = local.focus_reader ? oci_objectstorage_bucket.finops_cache[0].name : (local.admin_domain_access ? var.finops_web_bucket : "")
    FINOPS_MANAGED_CACHE         = local.focus_reader ? "1" : ""
    FINOPS_PREFER_PRICED_FEED    = local.focus_reader ? "recent" : ""
    FINOPS_COMPARTMENT           = local.finops_data_compartment
    FINOPS_IMPORT_CACHE          = "1"
    FINOPS_TABLE_NAME            = local.focus_reader ? local.focus_table : var.finops_table_name
    FINOPS_PERIOD_PREFIX         = local.focus_reader ? "priced:" : ""
    FINOPS_CHARGE_STORAGE        = local.focus_reader ? "rolling" : var.finops_charge_storage
    FINOPS_CHILD_BUDGETS         = "1"
    USE_AUDIT                    = "false"
    AUDIT_ALERTS_ENABLED         = tostring(var.enable_admin_audit_alerts && local.audit_connector_enabled)
    AUDIT_RELAY_REGISTRY_BUCKET  = try(oci_objectstorage_bucket.relay_registry[0].name, "")
    AUDIT_ALERT_REGIONS          = join(",", sort(tolist(local.audit_region_filter)))
    AUDIT_BUCKET                 = local.data_names.audit
    ORCHESTRATOR_FUNCTION_ID     = oci_functions_function.orchestrator[0].id
    ORCHESTRATOR_INVOKE_ENDPOINT = oci_functions_function.orchestrator[0].invoke_endpoint
    CUSTOM_FUNCTION_ID           = var.enable_custom_checks ? oci_functions_function.custom[0].id : ""
    CUSTOM_POLICY_MANAGEMENT     = tostring(var.enable_custom_checks && var.custom_policy_management)
  }, local.v3_read_env)
  freeform_tags = var.freeform_tags

  source_details {
    source_type = "ARCHIVE"
    handler     = local.source_details.handler
    archive_source_details {
      archive_source_type = "OBJECT_STORAGE_ARCHIVE"
      namespace           = local.namespace
      bucket              = oci_objectstorage_bucket.code.name
      object              = coalesce(var.admin_code_object, local.application_code_object)
      object_version_id   = var.admin_code_object == "" ? local.bundled_version_id : null
    }
    runtime_config {
      runtime_config_type          = var.runtime_update_mode
      functions_runtime_name       = var.python_runtime
      functions_runtime_version_id = var.python_runtime_version_id != "" ? var.python_runtime_version_id : null
    }
  }

  lifecycle {
    precondition {
      condition     = var.admin_domain_url != "" && (var.admin_create_app || (var.admin_client_id != "" && var.admin_client_secret_id != ""))
      error_message = "enable_admin needs admin_domain_url, and either admin_create_app = true or an existing admin_client_id plus admin_client_secret_id (see docs/ADMIN.md)."
    }
    precondition {
      condition     = !var.admin_domain_wide_access || (var.admin_group_name == "" && var.admin_default_domain_url == "")
      error_message = "For one domain-wide OAuth app, set admin_domain_url and leave admin_group_name and admin_default_domain_url empty."
    }
    precondition {
      condition     = local.admin_domain_access || local.portal_group != ""
      error_message = "Set admin_group_name for restricted sign-in or explicitly enable admin_domain_wide_access."
    }
    precondition {
      condition     = var.finops_web_bucket == "" || (local.admin_domain_access && local.use_nosql && var.finops_web_bucket_compartment_id != "" && var.finops_budget_bucket_compartment_id != "")
      error_message = "The embedded FinOps dashboard requires domain-wide sign-in, NoSQL, and both FinOps source bucket compartment OCIDs."
    }
  }

  depends_on = [oci_identity_policy.code_read]
}

resource "oci_apigateway_gateway" "viewer" {
  lifecycle {
    precondition {
      condition     = local.admin_enabled
      error_message = "Enable Identity Domain sign-in to deploy the portal."
    }
  }
  count          = local.viewer_enabled ? 1 : 0
  compartment_id = var.compartment_ocid
  display_name   = "${local.prefix}-viewer"
  endpoint_type  = "PUBLIC"
  subnet_id      = local.viewer_subnet_id
  freeform_tags  = var.freeform_tags
}

resource "oci_apigateway_deployment" "viewer" {
  count          = local.viewer_enabled ? 1 : 0
  compartment_id = var.compartment_ocid
  gateway_id     = oci_apigateway_gateway.viewer[0].id
  display_name   = "${local.prefix}-viewer"
  path_prefix    = "/viewer"
  freeform_tags  = var.freeform_tags

  specification {
    dynamic "routes" {
      for_each = local.admin_enabled ? ["/signed-out"] : []
      content {
        path    = routes.value
        methods = ["GET"]
        backend {
          type   = "STOCK_RESPONSE_BACKEND"
          status = 200
          body   = "<!doctype html><title>OCI Cloud Compass</title><p>Signed out of OCI Cloud Compass.</p><a href='/admin/'>Sign in</a>"
          headers {
            name  = "Content-Type"
            value = "text/html; charset=utf-8"
          }
          headers {
            name  = "Cache-Control"
            value = "no-store"
          }
        }
      }
    }
    dynamic "routes" {
      for_each = local.admin_enabled ? ["/"] : []
      content {
        path    = routes.value
        methods = ["GET"]
        backend {
          type   = "STOCK_RESPONSE_BACKEND"
          status = 302
          headers {
            name  = "Location"
            value = "/admin/"
          }
          headers {
            name  = "Cache-Control"
            value = "no-store"
          }
        }
      }
    }
  }

  depends_on = [oci_identity_policy.apigw_invoke, oci_apigateway_deployment.admin]
}
