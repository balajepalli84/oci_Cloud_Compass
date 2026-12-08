from __future__ import annotations

import oci

from .base import Collector, IGNORED_STATES, g, list_all, register


@register
class OkeCluster(Collector):
    resource_type = "oke_cluster"
    description = "OKE clusters: public Kubernetes API endpoint, version, cluster type."
    max_threads = 2
    attributes = {
        "has_public_endpoint": "Kubernetes API endpoint has a public IP",
        "kubernetes_version": "version", "cluster_type": "BASIC_CLUSTER | ENHANCED_CLUSTER",
        "vcn_id": "VCN OCID", "api_subnet_id": "API endpoint subnet", "api_subnet_name": "subnet name",
        "api_nsg_ids": "API endpoint NSGs",
    }

    def list_in_compartment(self, comp):
        ce = self.client(oci.container_engine.ContainerEngineClient)
        out = []
        for c in list_all(ce.list_clusters, comp.id):
            if c.lifecycle_state in IGNORED_STATES:
                continue
            ep = g(c, "endpoint_config")
            subnet = self.subnet_info(g(ep, "subnet_id")) or {}
            out.append(self.make(
                c.id, c.name, c.compartment_id, c.lifecycle_state, g(c.metadata, "time_created"), c,
                has_public_endpoint=bool(g(ep, "is_public_ip_enabled") or g(c, "endpoints", "public_endpoint")),
                kubernetes_version=c.kubernetes_version, cluster_type=g(c, "type"), vcn_id=c.vcn_id,
                api_subnet_id=g(ep, "subnet_id"), api_subnet_name=subnet.get("name"),
                api_nsg_ids=list(g(ep, "nsg_ids", default=[]) or [])))
        return out


@register
class ApiGateway(Collector):
    resource_type = "api_gateway"
    description = "API Gateways: public vs private endpoint."
    search_type = "apigateway"
    attributes = {"endpoint_type": "PUBLIC | PRIVATE", "is_public": "public endpoint",
                  "subnet_id": "subnet", "nsg_ids": "network security groups"}

    def list_in_compartment(self, comp):
        gw = self.client(oci.apigateway.GatewayClient)
        return [self.make(x.id, x.display_name, x.compartment_id, x.lifecycle_state, x.time_created, x,
                          endpoint_type=x.endpoint_type, is_public=x.endpoint_type == "PUBLIC",
                          subnet_id=x.subnet_id, nsg_ids=list(g(x, "network_security_group_ids", default=[]) or []))
                for x in list_all(gw.list_gateways, comp.id)]
