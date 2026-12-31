resource "oci_identity_domains_app" "admin_default" {
  provider      = oci.home
  count         = local.admin_default_login ? 1 : 0
  idcs_endpoint = local.admin_login_domain
  display_name  = "${local.prefix}-cloud-compass"
  description   = "Cloud Compass shared sign-in through the Default identity domain"
  schemas       = ["urn:ietf:params:scim:schemas:oracle:idcs:App"]

  based_on_template {
    value = "CustomWebAppTemplateId"
  }

  active                    = true
  is_oauth_client           = true
  client_type               = "confidential"
  allowed_grants            = ["authorization_code"]
  allowed_operations        = ["introspect"]
  redirect_uris             = [for p in local.admin_paths : "https://${local.admin_host}${p}"]
  post_logout_redirect_uris = ["https://${local.admin_host}/viewer/signed-out"]
  show_in_my_apps           = false
  allow_access_control      = false

  lifecycle {
    ignore_changes = [schemas]
    precondition {
      condition     = local.admin_create_app
      error_message = "The Default-domain cutover needs the Terraform-managed Admin app and Vault configuration."
    }
  }
}

resource "oci_vault_secret" "admin_default_client" {
  count          = local.admin_default_login ? 1 : 0
  compartment_id = var.compartment_ocid
  vault_id       = local.admin_vault_id
  key_id         = var.admin_key_id != "" ? var.admin_key_id : try(oci_kms_key.admin[0].id, null)
  secret_name    = "${local.prefix}-cloud-compass-client-secret"
  description    = "Default-domain OAuth client secret for the Cloud Compass gateway"

  secret_content {
    content_type = "BASE64"
    content      = base64encode(oci_identity_domains_app.admin_default[0].client_secret)
  }
  freeform_tags = var.freeform_tags
}
