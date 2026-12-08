variable "deploy_application" {
  type        = bool
  default     = true
  description = "Deploy the bundled Compass application. Leave enabled for a complete installation."
}

locals {
  bundled_release_path   = "${path.module}/../release/compass-console-release.zip"
  bundled_release_sha256 = trimspace(file("${local.bundled_release_path}.sha256"))
  bundled_release_name   = "compass-console-${substr(local.bundled_release_sha256, 0, 16)}.zip"
}

# A new digest defers the checkout-local path until Apply. Resource Manager
# uses different checkouts for Plan and Apply, with different file mtimes.
resource "terraform_data" "release_source" {
  input            = local.bundled_release_path
  triggers_replace = local.bundled_release_sha256
}

resource "oci_objectstorage_object" "bundled_release" {
  count        = local.functions_enabled && var.code_object == "" ? 1 : 0
  namespace    = local.namespace
  bucket       = oci_objectstorage_bucket.code.name
  object       = local.bundled_release_name
  source       = terraform_data.release_source.output
  content_type = "application/zip"

  lifecycle {
    create_before_destroy = true
    ignore_changes        = [source]
    replace_triggered_by  = [terraform_data.release_source]

    precondition {
      condition     = filesha256(local.bundled_release_path) == local.bundled_release_sha256
      error_message = "The bundled Compass release does not match its SHA-256 digest."
    }
  }
}

# Preserve the version uploaded for this digest across refreshes of the object resource.
resource "terraform_data" "release_version" {
  count            = local.functions_enabled && var.code_object == "" ? 1 : 0
  input            = oci_objectstorage_object.bundled_release[0].version_id
  triggers_replace = local.bundled_release_sha256

  lifecycle {
    ignore_changes = [input]
    postcondition {
      condition     = try(length(self.output) > 0, false)
      error_message = "The release bucket must return a version ID for the bundled application."
    }
  }
}

locals {
  bundled_version_id = try(terraform_data.release_version[0].output, null)
}
