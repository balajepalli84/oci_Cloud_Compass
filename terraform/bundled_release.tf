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

resource "oci_objectstorage_object" "bundled_release" {
  count        = local.functions_enabled && var.code_object == "" ? 1 : 0
  namespace    = local.namespace
  bucket       = oci_objectstorage_bucket.code.name
  object       = local.bundled_release_name
  source       = local.bundled_release_path
  content_type = "application/zip"

  lifecycle {
    create_before_destroy = true

    precondition {
      condition     = filesha256(local.bundled_release_path) == local.bundled_release_sha256
      error_message = "The bundled Compass release does not match its SHA-256 digest."
    }
  }
}
