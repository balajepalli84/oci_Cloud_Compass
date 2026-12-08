from __future__ import annotations

from collections import defaultdict

import oci

from .base import Collector, IGNORED_STATES, g, list_all, register


@register
class ComputeInstance(Collector):
    resource_type = "compute_instance"
    description = "Compute VM and bare-metal instances, with their VNICs, public IPs and subnets."
    search_type = "instance"
    attributes = {
        "has_public_ip": "true if any VNIC has a public IP",
        "public_ips": "list of public IP addresses",
        "private_ips": "list of private IP addresses",
        "in_public_subnet": "true if any VNIC sits in a subnet that allows public IPs",
        "subnet_ids": "subnet OCIDs of all VNICs",
        "subnet_names": "subnet display names of all VNICs",
        "vcn_ids": "VCN OCIDs of all VNICs",
        "vnics": "list of {vnic_id,is_primary,public_ip,private_ip,subnet_id,subnet_name,subnet_is_public,subnet_cidr,vcn_id,nsg_ids}",
        "nsg_ids": "all NSG OCIDs attached to any VNIC",
        "shape": "instance shape",
        "availability_domain": "availability domain",
        "fault_domain": "fault domain",
        "image_id": "source image OCID",
        "kms_key_id": "customer-managed key for the boot volume, if any",
        "is_pv_encryption_in_transit_enabled": "paravirtualized in-transit encryption",
        "legacy_imds_endpoints_disabled": "true when IMDSv1 endpoints are disabled",
        "secure_boot_enabled": "Secure Boot platform setting (null when not applicable)",
    }

    def list_in_compartment(self, comp):
        compute = self.client(oci.core.ComputeClient)
        vn = self.client(oci.core.VirtualNetworkClient)
        instances = [i for i in list_all(compute.list_instances, comp.id)
                     if i.lifecycle_state not in IGNORED_STATES]
        if not instances:
            return []
        by_instance = defaultdict(list)
        for a in list_all(compute.list_vnic_attachments, comp.id):
            if a.vnic_id and a.lifecycle_state == "ATTACHED":
                by_instance[a.instance_id].append(a)

        def vnic(att):
            v = vn.get_vnic(att.vnic_id).data
            s = self.subnet_info(v.subnet_id) or {}
            return {
                "vnic_id": v.id, "is_primary": bool(v.is_primary), "public_ip": v.public_ip,
                "private_ip": v.private_ip, "subnet_id": v.subnet_id,
                "subnet_name": s.get("name"), "subnet_is_public": s.get("is_public"),
                "subnet_cidr": s.get("cidr_block"), "vcn_id": s.get("vcn_id"),
                "nsg_ids": list(v.nsg_ids or []),
            }

        out = []
        for i in instances:
            vnics = [vnic(a) for a in by_instance.get(i.id, [])]
            out.append(self.make(
                i.id, i.display_name, i.compartment_id, i.lifecycle_state, i.time_created, i,
                has_public_ip=any(v["public_ip"] for v in vnics),
                public_ips=[v["public_ip"] for v in vnics if v["public_ip"]],
                private_ips=[v["private_ip"] for v in vnics if v["private_ip"]],
                in_public_subnet=any(v["subnet_is_public"] for v in vnics),
                subnet_ids=sorted({v["subnet_id"] for v in vnics if v["subnet_id"]}),
                subnet_names=sorted({v["subnet_name"] for v in vnics if v["subnet_name"]}),
                vcn_ids=sorted({v["vcn_id"] for v in vnics if v["vcn_id"]}),
                nsg_ids=sorted({n for v in vnics for n in v["nsg_ids"]}),
                vnics=vnics, shape=i.shape, availability_domain=i.availability_domain,
                fault_domain=i.fault_domain, image_id=g(i, "image_id"),
                kms_key_id=g(i, "source_details", "kms_key_id"),
                is_pv_encryption_in_transit_enabled=g(i, "launch_options", "is_pv_encryption_in_transit_enabled"),
                legacy_imds_endpoints_disabled=g(i, "instance_options", "are_legacy_imds_endpoints_disabled"),
                secure_boot_enabled=g(i, "platform_config", "is_secure_boot_enabled"),
            ))
        return out
