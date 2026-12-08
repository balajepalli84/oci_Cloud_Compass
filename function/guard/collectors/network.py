from __future__ import annotations

import oci

from .base import (Collector, IGNORED_STATES, PROTOCOL_NAMES, PUBLIC_CIDRS, g, list_all,
                   port_range, register)

RULE_DOC = ("list of {source,source_type,protocol(tcp|udp|icmp|icmpv6|all),port_min,port_max,"
            "is_stateless,description}; ports default to 0-65535 when unrestricted")


def _norm_ingress(source, source_type, proto, tcp, udp, stateless, desc):
    name = PROTOCOL_NAMES.get(str(proto), str(proto))
    if name == "tcp":
        lo, hi = port_range(tcp)
    elif name == "udp":
        lo, hi = port_range(udp)
    elif name == "all":
        lo, hi = 0, 65535
    else:
        lo = hi = None
    return {"source": source, "source_type": source_type, "protocol": name, "port_min": lo,
            "port_max": hi, "is_stateless": bool(stateless), "description": desc}


def _public_ports(rules):
    return sorted({f"{r['protocol']}:{r['port_min']}-{r['port_max']}" for r in rules
                   if r["source"] in PUBLIC_CIDRS})


@register
class Vcn(Collector):
    resource_type = "vcn"
    description = "Virtual cloud networks."
    search_type = "vcn"
    attributes = {"cidr_blocks": "list of CIDR blocks", "dns_label": "DNS label"}

    def list_in_compartment(self, comp):
        vn = self.client(oci.core.VirtualNetworkClient)
        return [self.make(v.id, v.display_name, v.compartment_id, v.lifecycle_state, v.time_created, v,
                          cidr_blocks=list(v.cidr_blocks or [v.cidr_block]), dns_label=v.dns_label)
                for v in list_all(vn.list_vcns, comp.id)]


@register
class Subnet(Collector):
    resource_type = "subnet"
    description = "Subnets: public/private, routing to an internet gateway, attached security lists."
    search_type = "subnet"
    attributes = {
        "is_public": "public IPs are allowed on VNICs (prohibit_public_ip_on_vnic is false)",
        "routes_to_internet_gateway": "route table has a rule targeting an internet gateway",
        "cidr_block": "CIDR block", "vcn_id": "VCN OCID", "route_table_id": "route table OCID",
        "security_list_ids": "attached security lists", "availability_domain": "null for regional subnets",
        "dns_label": "DNS label",
    }

    def list_in_compartment(self, comp):
        vn = self.client(oci.core.VirtualNetworkClient)
        out = []
        for s in list_all(vn.list_subnets, comp.id):
            info = self.subnet_info(s.id) or {}
            out.append(self.make(
                s.id, s.display_name, s.compartment_id, s.lifecycle_state, s.time_created, s,
                is_public=not s.prohibit_public_ip_on_vnic,
                routes_to_internet_gateway=info.get("routes_to_internet_gateway"),
                cidr_block=s.cidr_block, vcn_id=s.vcn_id, route_table_id=s.route_table_id,
                security_list_ids=list(s.security_list_ids or []),
                availability_domain=s.availability_domain, dns_label=s.dns_label))
        return out


@register
class InternetGateway(Collector):
    resource_type = "internet_gateway"
    description = "Internet gateways (useful for 'no internet gateways in compartment X')."
    search_type = "internetgateway"
    attributes = {"is_enabled": "gateway enabled", "vcn_id": "VCN OCID"}

    supports_get_one = True

    def _build(self, i) -> dict:
        return self.make(i.id, i.display_name, i.compartment_id, i.lifecycle_state, i.time_created, i,
                         is_enabled=bool(i.is_enabled), vcn_id=i.vcn_id)

    def list_in_compartment(self, comp):
        vn = self.client(oci.core.VirtualNetworkClient)
        return [self._build(i) for i in list_all(vn.list_internet_gateways, comp.id)]

    def get_one(self, rid: str):
        vn = self.client(oci.core.VirtualNetworkClient)
        try:
            i = vn.get_internet_gateway(rid).data
        except oci.exceptions.ServiceError as e:
            if e.status == 404:
                return None
            raise
        return None if i.lifecycle_state in IGNORED_STATES else self._build(i)


@register
class SecurityList(Collector):
    resource_type = "security_list"
    description = "VCN security lists with normalized ingress/egress rules."
    search_type = "securitylist"
    attributes = {
        "ingress_rules": RULE_DOC, "egress_rules": "list of {destination,protocol,port_min,port_max}",
        "allows_public_ingress": "any ingress rule whose source is 0.0.0.0/0 or ::/0",
        "public_ingress_ports": "e.g. ['tcp:22-22'] for public sources", "vcn_id": "VCN OCID",
    }

    supports_get_one = True

    def _build(self, sl) -> dict:
        ingress = [_norm_ingress(r.source, r.source_type, r.protocol, r.tcp_options, r.udp_options,
                                 r.is_stateless, r.description)
                   for r in sl.ingress_security_rules or []]
        egress = []
        for r in sl.egress_security_rules or []:
            n = _norm_ingress(r.destination, r.destination_type, r.protocol, r.tcp_options,
                              r.udp_options, r.is_stateless, r.description)
            n["destination"] = n.pop("source")
            n.pop("source_type", None)
            egress.append(n)
        return self.make(
            sl.id, sl.display_name, sl.compartment_id, sl.lifecycle_state, sl.time_created, sl,
            ingress_rules=ingress, egress_rules=egress, vcn_id=sl.vcn_id,
            allows_public_ingress=any(r["source"] in PUBLIC_CIDRS for r in ingress),
            public_ingress_ports=_public_ports(ingress))

    def list_in_compartment(self, comp):
        vn = self.client(oci.core.VirtualNetworkClient)
        return [self._build(sl) for sl in list_all(vn.list_security_lists, comp.id)]

    def get_one(self, rid: str):
        vn = self.client(oci.core.VirtualNetworkClient)
        try:
            sl = vn.get_security_list(rid).data
        except oci.exceptions.ServiceError as e:
            if e.status == 404:
                return None
            raise
        return None if sl.lifecycle_state in IGNORED_STATES else self._build(sl)


@register
class NetworkSecurityGroup(Collector):
    resource_type = "network_security_group"
    description = "Network security groups with normalized ingress/egress rules."
    search_type = "networksecuritygroup"
    attributes = SecurityList.attributes

    supports_get_one = True

    def _build(self, vn, n) -> dict:
        ingress, egress = [], []
        for r in list_all(vn.list_network_security_group_security_rules, n.id):
            if r.direction == "INGRESS":
                ingress.append(_norm_ingress(r.source, r.source_type, r.protocol, r.tcp_options,
                                             r.udp_options, r.is_stateless, r.description))
            else:
                e = _norm_ingress(r.destination, r.destination_type, r.protocol, r.tcp_options,
                                  r.udp_options, r.is_stateless, r.description)
                e["destination"] = e.pop("source")
                e.pop("source_type", None)
                egress.append(e)
        return self.make(
            n.id, n.display_name, n.compartment_id, n.lifecycle_state, n.time_created, n,
            ingress_rules=ingress, egress_rules=egress, vcn_id=n.vcn_id,
            allows_public_ingress=any(r["source"] in PUBLIC_CIDRS for r in ingress),
            public_ingress_ports=_public_ports(ingress))

    def list_in_compartment(self, comp):
        vn = self.client(oci.core.VirtualNetworkClient)
        return [self._build(vn, n) for n in list_all(vn.list_network_security_groups, compartment_id=comp.id)
                if n.lifecycle_state not in IGNORED_STATES]

    def get_one(self, rid: str):
        vn = self.client(oci.core.VirtualNetworkClient)
        try:
            n = vn.get_network_security_group(rid).data
            return None if n.lifecycle_state in IGNORED_STATES else self._build(vn, n)   # _build lists the rules
        except oci.exceptions.ServiceError as e:
            if e.status == 404:      # deleted (or being deleted) since the event: not an error
                return None
            raise


@register
class LoadBalancer(Collector):
    resource_type = "load_balancer"
    description = "Classic/flexible load balancers: public vs private, listener protocols and TLS."
    search_type = "loadbalancer"
    attributes = {
        "is_public": "has a public IP", "is_private": "private load balancer",
        "public_ips": "public IP addresses", "shape": "shape name",
        "listeners": "list of {name,protocol,port,ssl_enabled}",
        "has_unencrypted_listener": "an HTTP listener without TLS configuration",
        "subnet_ids": "subnets", "nsg_ids": "network security groups",
    }

    def list_in_compartment(self, comp):
        lb = self.client(oci.load_balancer.LoadBalancerClient)
        out = []
        for l in list_all(lb.list_load_balancers, comp.id):
            listeners = [{"name": n, "protocol": x.protocol, "port": x.port,
                          "ssl_enabled": x.ssl_configuration is not None}
                         for n, x in (l.listeners or {}).items()]
            pub = [a.ip_address for a in l.ip_addresses or [] if a.is_public]
            out.append(self.make(
                l.id, l.display_name, l.compartment_id, l.lifecycle_state, l.time_created, l,
                is_public=bool(pub), is_private=bool(l.is_private), public_ips=pub,
                shape=l.shape_name, listeners=listeners,
                has_unencrypted_listener=any(x["protocol"] == "HTTP" and not x["ssl_enabled"] for x in listeners),
                subnet_ids=list(l.subnet_ids or []), nsg_ids=list(l.network_security_group_ids or [])))
        return out
