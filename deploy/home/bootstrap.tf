# This function has no API Gateway route. Resource Manager invokes it through the OCI Functions API.
resource "oci_functions_function" "bootstrap" {
  count              = local.functions_enabled && local.use_nosql ? 1 : 0
  application_id     = oci_functions_application.app.id
  display_name       = "deployment-bootstrap"
  memory_in_mbs      = 512
  timeout_in_seconds = 180
  config = {
    FN_ROLE          = "deployment_bootstrap"
    CONFIG_TABLE     = local.data_names.config
    DATA_COMPARTMENT = var.compartment_ocid
  }
  freeform_tags = var.freeform_tags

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
  depends_on = [oci_identity_policy.code_read]
}

resource "oci_identity_policy" "bootstrap" {
  provider       = oci.home
  count          = local.functions_enabled && local.use_nosql && var.create_iam ? 1 : 0
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-deployment-bootstrap"
  description    = "Allow the deployment bootstrap function to seed the Compass configuration table"
  statements = [
    "Allow any-user to use nosql-rows in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.bootstrap[0].id}', target.nosql-table.name = '${local.data_names.config}'}",
  ]
}

resource "oci_functions_invoke_function" "bootstrap" {
  count                 = local.functions_enabled && local.use_nosql ? 1 : 0
  function_id           = oci_functions_function.bootstrap[0].id
  fn_invoke_type        = "sync"
  base64_encode_content = true
  invoke_function_body_base64_encoded = base64encode(jsonencode({
    rules      = local.rules_document
    deployment = local.deployment_document
  }))
  depends_on = [oci_identity_policy.bootstrap]

  lifecycle {
    postcondition {
      condition     = try(jsondecode(base64decode(self.content)).initialized == true, false)
      error_message = "Compass configuration bootstrap did not return success. Check the deployment-bootstrap function logs."
    }
  }
}

# The generated cursor key stays in stack state and is shared by the Functions that read v3 data.
resource "random_password" "cursor_signing_key" {
  length  = 48
  special = false
}
