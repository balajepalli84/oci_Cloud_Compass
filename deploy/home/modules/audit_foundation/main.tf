terraform {
  required_providers {
    oci = { source = "oracle/oci" }
  }
}

variable "region" { type = string }
variable "settings" {
  type = object({
    prefix         = string
    compartment_id = string
    namespace      = string
    archive        = string
    digest         = string
    tags           = map(string)
  })
}
locals {
  name = "${var.settings.prefix}-audit-${var.region}"
  cidr = "10.244.0.0/27"
  tags = merge(var.settings.tags, { component = "regional-audit" })
}

resource "oci_core_vcn" "relay" {
  compartment_id = var.settings.compartment_id
  display_name   = local.name
  cidr_blocks    = [local.cidr]
  dns_label      = "audrelay"
  freeform_tags  = local.tags
}

resource "oci_core_nat_gateway" "relay" {
  compartment_id = var.settings.compartment_id
  display_name   = local.name
  vcn_id         = oci_core_vcn.relay.id
  freeform_tags  = local.tags
}

resource "oci_core_route_table" "relay" {
  compartment_id = var.settings.compartment_id
  display_name   = local.name
  vcn_id         = oci_core_vcn.relay.id

  route_rules {
    destination       = "0.0.0.0/0"
    destination_type  = "CIDR_BLOCK"
    network_entity_id = oci_core_nat_gateway.relay.id
  }
}

resource "oci_core_security_list" "relay" {
  compartment_id = var.settings.compartment_id
  display_name   = local.name
  vcn_id         = oci_core_vcn.relay.id

  egress_security_rules {
    destination = "0.0.0.0/0"
    protocol    = "6"
    tcp_options {
      min = 443
      max = 443
    }
  }
}

resource "oci_core_subnet" "relay" {
  compartment_id             = var.settings.compartment_id
  display_name               = local.name
  vcn_id                     = oci_core_vcn.relay.id
  cidr_block                 = local.cidr
  prohibit_public_ip_on_vnic = true
  route_table_id             = oci_core_route_table.relay.id
  security_list_ids          = [oci_core_security_list.relay.id]
  dns_label                  = "relay"
}

resource "oci_functions_application" "relay" {
  compartment_id = var.settings.compartment_id
  display_name   = local.name
  subnet_ids     = [oci_core_subnet.relay.id]
  shape          = "GENERIC_X86"
  freeform_tags  = local.tags
}

resource "oci_objectstorage_bucket" "code" {
  compartment_id = var.settings.compartment_id
  namespace      = var.settings.namespace
  name           = "${local.name}-code"
  access_type    = "NoPublicAccess"
  freeform_tags  = local.tags

  versioning = "Enabled"
}

resource "oci_objectstorage_object" "code" {
  namespace = var.settings.namespace
  bucket    = oci_objectstorage_bucket.code.name
  object    = "scanner-${substr(var.settings.digest, 0, 16)}.zip"
  source    = var.settings.archive
  lifecycle {
    create_before_destroy = true
    ignore_changes        = [source]
  }
}

output "application_id" { value = oci_functions_application.relay.id }
output "bucket" { value = oci_objectstorage_bucket.code.name }

output "archive_name" { value = oci_objectstorage_object.code.object }
output "version_id" { value = oci_objectstorage_object.code.version_id }
