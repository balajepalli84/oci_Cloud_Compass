# Admin screen: sign-in handled by API Gateway itself (OpenID Connect against an Identity Domain), as in
# https://www.ateam-oracle.com/oidc-oci-api-gateway. The browser never handles tokens.
#
#   Identity Domain application (confidential, authorization code, Introspect allowed)
#        -> client secret in OCI Vault -> read by the gateway through a dynamic group + policy
#        -> second deployment at /admin with TOKEN_AUTHENTICATION + an OAUTH2 failure policy (cookie session)
#
# Group-restricted apps require assignment. Functions also verify membership on every route.

locals {
  admin_create_app    = local.admin_enabled && var.admin_create_app
  admin_create_vault  = local.admin_create_app && var.admin_vault_id == ""
  admin_domain        = trimsuffix(var.admin_domain_url, "/")
  admin_default_login = local.admin_enabled && var.admin_default_domain_url != ""
  admin_domain_access = local.admin_default_login || (local.admin_enabled && var.admin_domain_wide_access)
  admin_login_domain  = local.admin_default_login ? trimsuffix(var.admin_default_domain_url, "/") : local.admin_domain
  admin_discovery     = "${trimsuffix(local.admin_login_domain, ":443")}/.well-known/openid-configuration"
  admin_host          = local.admin_enabled ? oci_apigateway_gateway.viewer[0].hostname : ""
  admin_paths         = ["/admin/", "/admin", "/admin/api/health", "/admin/api/data", "/admin/api/admin/rules", "/admin/api/admin/versions", "/admin/api/admin/whoami"]
  admin_api_routes    = { "/api/admin/{route}" = ["GET", "POST", "PUT"] }

  portal_group    = local.admin_domain_access ? "" : trimspace(var.admin_group_name)
  portal_group_id = local.portal_group == "" ? "" : try(data.oci_identity_domains_groups.admin[0].groups[0].id, "")

  admin_original_client_id      = local.admin_create_app ? oci_identity_domains_app.admin[0].name : var.admin_client_id
  admin_original_secret_id      = local.admin_create_app ? oci_vault_secret.admin_client[0].id : var.admin_client_secret_id
  admin_original_secret_version = local.admin_create_app ? oci_vault_secret.admin_client[0].current_version_number : var.admin_client_secret_version
  admin_client_id               = local.admin_default_login ? oci_identity_domains_app.admin_default[0].name : local.admin_original_client_id
  admin_secret_id               = local.admin_default_login ? oci_vault_secret.admin_default_client[0].id : local.admin_original_secret_id
  admin_secret_version          = local.admin_default_login ? oci_vault_secret.admin_default_client[0].current_version_number : local.admin_original_secret_version
  admin_vault_id                = var.admin_vault_id != "" ? var.admin_vault_id : try(oci_kms_vault.admin[0].id, "")
}

# ---- the OAuth application in the Identity Domain ----
data "oci_identity_domains_groups" "admin" {
  provider      = oci.home
  count         = local.admin_create_app && var.admin_group_name != "" ? 1 : 0
  idcs_endpoint = local.admin_domain
  group_filter  = "displayName eq ${jsonencode(var.admin_group_name)}"
}

resource "oci_identity_domains_group" "compass_admins" {
  provider      = oci.home
  count         = local.admin_enabled ? 1 : 0
  idcs_endpoint = local.admin_login_domain
  schemas       = ["urn:ietf:params:scim:schemas:core:2.0:Group"]
  display_name  = "${local.prefix}-administrators"
  lifecycle {
    ignore_changes = [schemas, members]
  }
}

resource "oci_identity_domains_app" "admin" {
  provider      = oci.home
  count         = local.admin_create_app ? 1 : 0
  idcs_endpoint = local.admin_domain
  display_name  = "${local.prefix}-admin"
  description   = "OCI Config Guard admin screen (sign-in handled by API Gateway)"
  schemas       = ["urn:ietf:params:scim:schemas:oracle:idcs:App"]

  based_on_template {
    value = "CustomWebAppTemplateId"
  }

  active             = true
  is_oauth_client    = true
  client_type        = "confidential"
  allowed_grants     = ["authorization_code"]
  allowed_operations = ["introspect"] # the gateway validates tokens through the introspection endpoint
  # Every gateway route that can start a login must be a registered redirect URL (the full route URL).
  redirect_uris             = [for p in local.admin_paths : "https://${local.admin_host}${p}"]
  post_logout_redirect_uris = ["https://${local.admin_host}/viewer/signed-out"]
  show_in_my_apps           = false
  # The Function authorizes writes using the signed group claim.
  allow_access_control = !local.admin_domain_access && var.admin_group_name != ""

  lifecycle {
    ignore_changes = [schemas] # Identity Domains adds its application extension schemas on creation.
    precondition {
      condition     = local.admin_domain_access || trimspace(var.admin_group_name) != ""
      error_message = "For full administrator access, select an Identity Domain group. For domain-wide review access, enable admin_domain_wide_access."
    }
    precondition {
      condition     = var.admin_group_name == "" || try(length(data.oci_identity_domains_groups.admin[0].groups) == 1, false)
      error_message = "Group ${var.admin_group_name} was not found in the Identity Domain (admin_group_name is the group's display name)."
    }
  }
}

resource "oci_identity_domains_grant" "admin_group" {
  provider        = oci.home
  count           = local.admin_create_app && var.admin_group_name != "" ? 1 : 0
  idcs_endpoint   = local.admin_domain
  schemas         = ["urn:ietf:params:scim:schemas:oracle:idcs:Grant"]
  grant_mechanism = "ADMINISTRATOR_TO_GROUP"

  grantee {
    type  = "Group"
    value = data.oci_identity_domains_groups.admin[0].groups[0].id
  }
  app {
    value = oci_identity_domains_app.admin[0].id
  }
}

# ---- the client secret, in Vault (the gateway reads it from here) ----
resource "oci_kms_vault" "admin" {
  count          = local.admin_create_vault ? 1 : 0
  compartment_id = var.compartment_ocid
  display_name   = "${local.prefix}-admin"
  vault_type     = "DEFAULT"
  freeform_tags  = var.freeform_tags
  lifecycle {
    precondition {
      condition     = var.admin_key_id == ""
      error_message = "Select the existing vault that owns the selected AES key, or clear both fields to create a new vault and key."
    }
  }
}

resource "oci_kms_key" "admin" {
  count               = local.admin_create_vault ? 1 : 0
  compartment_id      = var.compartment_ocid
  display_name        = "${local.prefix}-admin"
  management_endpoint = oci_kms_vault.admin[0].management_endpoint
  protection_mode     = "SOFTWARE"
  key_shape {
    algorithm = "AES"
    length    = 32
  }
  freeform_tags = var.freeform_tags
}

resource "oci_vault_secret" "admin_client" {
  count          = local.admin_create_app ? 1 : 0
  compartment_id = var.compartment_ocid
  vault_id       = local.admin_vault_id
  key_id         = var.admin_key_id != "" ? var.admin_key_id : try(oci_kms_key.admin[0].id, null)
  secret_name    = "${local.prefix}-admin-client-secret"
  description    = "Client secret of the Config Guard admin application"
  secret_content {
    content_type = "BASE64"
    content      = base64encode(oci_identity_domains_app.admin[0].client_secret)
  }
  freeform_tags = var.freeform_tags
  lifecycle {
    precondition {
      condition     = var.admin_vault_id == "" || var.admin_key_id != ""
      error_message = "Supply admin_key_id when creating the OAuth client secret in an existing admin_vault_id."
    }
  }
}

# ---- let API Gateways in this compartment read that one secret ----
# No dynamic group: tenancies cap those, so the policy matches the gateway's own principal instead.
resource "oci_identity_policy" "gateway_secret" {
  provider       = oci.home
  count          = local.admin_enabled && var.create_iam ? 1 : 0
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-gateway-secret-project"
  description    = "Lets the gateway read the admin OAuth client secret from Vault"
  statements = [for secret in distinct([local.admin_original_secret_id, local.admin_secret_id]) :
  "Allow any-user to use secret-bundles in ${local.comp_ref} where all {request.principal.type = 'ApiGateway', request.principal.id = '${oci_apigateway_gateway.viewer[0].id}', target.secret.id = '${secret}'}"]
}

# ---- the signed-in deployment at /admin ----
resource "oci_apigateway_deployment" "admin" {
  count          = local.admin_enabled ? 1 : 0
  compartment_id = var.compartment_ocid
  gateway_id     = oci_apigateway_gateway.viewer[0].id
  display_name   = "${local.prefix}-admin"
  path_prefix    = "/admin"
  freeform_tags  = var.freeform_tags

  specification {
    request_policies {
      rate_limiting {
        rate_in_requests_per_second = 60
        rate_key                    = "CLIENT_IP"
      }
      authentication {
        type                        = "TOKEN_AUTHENTICATION"
        is_anonymous_access_allowed = false
        token_header                = "Authorization"
        token_auth_scheme           = "Bearer"

        validation_policy {
          type                        = "REMOTE_DISCOVERY"
          max_cache_duration_in_hours = 1
          # Object routes have no Function to verify the intended Compass client.
          dynamic "additional_validation_policy" {
            for_each = length(local.dashboard_objects) > 0 ? [1] : []
            content {
              verify_claims {
                key         = "client_id"
                values      = [local.admin_client_id]
                is_required = true
              }
            }
          }
          source_uri_details {
            type = "DISCOVERY_URI"
            uri  = local.admin_discovery
          }
          client_details {
            type                         = "CUSTOM"
            client_id                    = local.admin_client_id
            client_secret_id             = local.admin_secret_id
            client_secret_version_number = local.admin_secret_version
          }
        }

        validation_failure_policy {
          type                               = "OAUTH2"
          response_type                      = "CODE"
          scopes                             = ["openid", "email", "get_groups"]
          use_cookies_for_session            = true
          use_cookies_for_intermediate_steps = true
          use_pkce                           = true
          max_expiry_duration_in_hours       = var.admin_session_hours
          fallback_redirect_path             = "/admin/"
          logout_path                        = "/logout"
          # With a REMOTE_DISCOVERY validation policy the failure policy must reuse its discovery details.
          source_uri_details {
            type = "VALIDATION_BLOCK"
          }
          client_details {
            type                         = "CUSTOM"
            client_id                    = local.admin_client_id
            client_secret_id             = local.admin_secret_id
            client_secret_version_number = local.admin_secret_version
          }
        }
      }
    }

    # Fixed objects under the same signed-in deployment as the read-only dashboard APIs.
    dynamic "routes" {
      for_each = local.dashboard_objects
      content {
        path    = "/api/snapshots/${routes.key}"
        methods = ["GET"]
        request_policies {
          header_transformations {
            filter_headers {
              type = "ALLOW"
              items { name = "Accept" }
            }
          }
          query_parameter_transformations {
            filter_query_parameters {
              type = "ALLOW"
              items { name = "compass_revision" }
            }
          }
        }
        backend {
          type = "HTTP_BACKEND"
          url  = sensitive("https://objectstorage.${var.region}.oraclecloud.com${oci_objectstorage_preauthrequest.dashboard[routes.key].access_uri}")
          # Explicit defaults prevent zero-valued timeouts when an existing
          # Function route changes to an HTTP backend during an upgrade.
          connect_timeout_in_seconds = 60
          read_timeout_in_seconds    = 10
          send_timeout_in_seconds    = 10
        }
        response_policies {
          header_transformations {
            set_headers {
              items {
                name      = "Cache-Control"
                values    = ["private, no-store"]
                if_exists = "OVERWRITE"
              }
            }
          }
        }
      }
    }

    # The page and the read-only data, served to signed-in users.
    dynamic "routes" {
      for_each = ["/", "/api/data", "/api/health"]
      content {
        request_policies {
          header_transformations {
            set_headers {
              items {
                name      = "X-Compass-ID-Token"
                values    = ["$${request.auth[id_token]}"]
                if_exists = "OVERWRITE"
              }
            }
          }
        }
        path    = routes.value
        methods = ["GET"]
        backend {
          type        = "ORACLE_FUNCTIONS_BACKEND"
          function_id = oci_functions_function.viewer[0].id
        }
      }
    }

    routes {
      path    = "/logout"
      methods = ["GET"]
      backend {
        type                     = "OAUTH2_LOGOUT_BACKEND"
        allowed_post_logout_uris = ["https://${local.admin_host}/viewer/signed-out"]
      }
    }

    # The gateway overwrites caller-supplied identity headers with the signed-in user's claims.
    dynamic "routes" {
      for_each = local.admin_api_routes
      content {
        path    = routes.key
        methods = routes.value
        backend {
          type        = "ORACLE_FUNCTIONS_BACKEND"
          function_id = oci_functions_function.admin[0].id
        }
        request_policies {
          header_transformations {
            set_headers {
              items {
                name      = "X-Compass-ID-Token"
                values    = ["$${request.auth[id_token]}"]
                if_exists = "OVERWRITE"
              }
            }
          }
        }
      }
    }
  }

  depends_on = [oci_identity_policy.apigw_invoke, oci_identity_policy.gateway_secret, oci_identity_policy.admin_finops]
}
