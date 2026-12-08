# Functions run in a private subnet. A NAT gateway is required because the scanner calls the
# public API endpoints of every other subscribed region; the service gateway keeps same-region
# OCI traffic (Object Storage, Notifications) on the Oracle network.

data "oci_core_services" "all" {
  filter {
    name   = "name"
    values = ["All .* Services In Oracle Services Network"]
    regex  = true
  }
}

resource "oci_core_vcn" "fn" {
  count          = var.subnet_id == "" ? 1 : 0
  compartment_id = var.compartment_ocid
  display_name   = "${local.prefix}-vcn"
  cidr_blocks    = [var.vcn_cidr]
  dns_label      = substr(replace(local.prefix, "-", ""), 0, 15)
  freeform_tags  = var.freeform_tags
}

resource "oci_core_nat_gateway" "fn" {
  count          = var.subnet_id == "" ? 1 : 0
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.fn[0].id
  display_name   = "${local.prefix}-nat"
  freeform_tags  = var.freeform_tags
}

resource "oci_core_service_gateway" "fn" {
  count          = var.subnet_id == "" ? 1 : 0
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.fn[0].id
  display_name   = "${local.prefix}-sgw"
  services {
    service_id = data.oci_core_services.all.services[0].id
  }
  freeform_tags = var.freeform_tags
}

resource "oci_core_route_table" "fn" {
  count          = var.subnet_id == "" ? 1 : 0
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.fn[0].id
  display_name   = "${local.prefix}-rt"

  route_rules {
    destination       = data.oci_core_services.all.services[0].cidr_block
    destination_type  = "SERVICE_CIDR_BLOCK"
    network_entity_id = oci_core_service_gateway.fn[0].id
  }
  route_rules {
    destination       = "0.0.0.0/0"
    destination_type  = "CIDR_BLOCK"
    network_entity_id = oci_core_nat_gateway.fn[0].id
  }
  freeform_tags = var.freeform_tags
}

resource "oci_core_security_list" "fn" {
  count          = var.subnet_id == "" ? 1 : 0
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.fn[0].id
  display_name   = "${local.prefix}-sl"

  egress_security_rules {
    destination = "0.0.0.0/0"
    protocol    = "all"
  }
  # No ingress: functions are invoked through the Functions control plane, not the subnet.
  freeform_tags = var.freeform_tags
}

resource "oci_core_subnet" "fn" {
  count                      = var.subnet_id == "" ? 1 : 0
  compartment_id             = var.compartment_ocid
  vcn_id                     = oci_core_vcn.fn[0].id
  display_name               = "${local.prefix}-fn-subnet"
  cidr_block                 = var.vcn_cidr
  prohibit_public_ip_on_vnic = true
  route_table_id             = oci_core_route_table.fn[0].id
  security_list_ids          = [oci_core_security_list.fn[0].id]
  dns_label                  = "fn"
  freeform_tags              = var.freeform_tags
}

locals {
  subnet_id = var.subnet_id != "" ? var.subnet_id : oci_core_subnet.fn[0].id
}
