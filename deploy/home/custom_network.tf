locals {
  custom_network_count = local.functions_enabled && var.enable_custom_checks ? 1 : 0
}

resource "oci_core_vcn" "custom" {
  count          = local.custom_network_count
  compartment_id = var.compartment_ocid
  display_name   = "${local.prefix}-custom"
  cidr_blocks    = ["10.254.255.0/26"]
}

resource "oci_core_service_gateway" "custom" {
  count          = local.custom_network_count
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.custom[0].id
  services { service_id = data.oci_core_services.all.services[0].id }
}

resource "oci_core_route_table" "custom" {
  count          = local.custom_network_count
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.custom[0].id
  route_rules {
    destination_type  = "SERVICE_CIDR_BLOCK"
    destination       = data.oci_core_services.all.services[0].cidr_block
    network_entity_id = oci_core_service_gateway.custom[0].id
  }
}

resource "oci_core_security_list" "custom" {
  count          = local.custom_network_count
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.custom[0].id
  egress_security_rules {
    protocol         = "6"
    destination_type = "SERVICE_CIDR_BLOCK"
    destination      = data.oci_core_services.all.services[0].cidr_block
    tcp_options {
      min = 443
      max = 443
    }
  }
}

resource "oci_core_subnet" "custom" {
  count                      = local.custom_network_count
  compartment_id             = var.compartment_ocid
  vcn_id                     = oci_core_vcn.custom[0].id
  cidr_block                 = "10.254.255.0/26"
  prohibit_public_ip_on_vnic = true
  route_table_id             = oci_core_route_table.custom[0].id
  security_list_ids          = [oci_core_security_list.custom[0].id]
}

resource "oci_functions_application" "custom" {
  count          = local.custom_network_count
  compartment_id = var.compartment_ocid
  display_name   = "${local.prefix}-custom-checks"
  subnet_ids     = [oci_core_subnet.custom[0].id]
  shape          = "GENERIC_X86"
}
