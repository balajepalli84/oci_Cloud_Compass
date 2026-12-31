variable "existing_cursor_secret_id" {
  type        = string
  default     = ""
  description = "Existing regional Vault secret holding a cursor signing key of at least 32 bytes. Leave empty to use the stack Vault."
}

locals {
  cursor_secret_id = var.existing_cursor_secret_id != "" ? var.existing_cursor_secret_id : try(oci_vault_secret.cursor[0].id, "")
}

resource "oci_vault_secret" "cursor" {
  count          = local.v3_read && var.existing_cursor_secret_id == "" ? 1 : 0
  compartment_id = var.compartment_ocid
  vault_id       = local.admin_vault_id
  key_id         = var.admin_key_id != "" ? var.admin_key_id : try(oci_kms_key.admin[0].id, null)
  secret_name    = "${local.prefix}-cursor-key"
  secret_content {
    content_type = "BASE64"
    content      = base64encode(local.v3_cursor_signing_key)
  }
  lifecycle {
    precondition {
      condition     = local.admin_create_vault || (var.admin_vault_id != "" && var.admin_key_id != "")
      error_message = "Supply an existing cursor secret or a Vault and encryption key."
    }
  }
}

resource "oci_identity_policy" "cursor" {
  count          = local.iam_enabled && local.v3_read ? 1 : 0
  provider       = oci.home
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-cursor-read"
  description    = "Read the cursor secret for signed pagination"
  statements = [for id in concat(oci_functions_function.viewer[*].id, oci_functions_function.admin[*].id, oci_functions_function.orchestrator[*].id) :
    "Allow any-user to read secret-bundles in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${id}', target.secret.id = '${local.cursor_secret_id}'}"
  ]
}
