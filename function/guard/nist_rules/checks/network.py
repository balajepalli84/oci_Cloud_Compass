"""NIST SC-7 (boundary), CM-7 (least functionality) and SC-8 (transmission) checks."""
from __future__ import annotations

import re

import oci

from .common import GONE, _cached, _compartments
from .registry import OPEN_TO_WORLD, Violation, resource, setting

FULL_RANGE_STARTS = (None, 0, 1)
WEAK_PROTOCOLS = {"TLSv1", "TLSv1.1"}
KIND = {"security_list": "Security list", "network_security_group": "Network security group"}


def _kind(item) -> str:
    return KIND.get(item.get("resource_type"), "Security rule set")


def _all_ports(rule) -> bool:
    return rule.get("protocol") == "all" or (rule.get("port_min") in FULL_RANGE_STARTS
                                             and rule.get("port_max") in (None, 65535))


def _public_ingress(item) -> list[dict]:
    return [r for r in item.get("ingress_rules") or [] if r.get("source") in OPEN_TO_WORLD]


# ---------------------------------------------------------------- CM-7, SC-7 ingress and egress rules
@resource("CM-7.1", "security_list", "network_security_group")
def check_cm_7_1(item, ctx):
    """No ingress from the internet to database, admin or legacy service ports (full-range rules are SC-7.1)."""
    ports = [int(p) for p in setting(ctx, "CM-7.1", "risky_ports")]
    found = []
    for rule in _public_ingress(item):
        if rule.get("protocol") not in ("tcp", "udp") or _all_ports(rule):
            continue
        hit = [p for p in ports if (rule.get("port_min") or 0) <= p <= (rule.get("port_max") or 65535)]
        if hit:
            found.append({**rule, "risky_ports": hit})
    if found:
        listed = sorted({p for r in found for p in r["risky_ports"]})
        return Violation(f"{_kind(item)} {item['name']} allows ports {', '.join(map(str, listed))} from the internet",
                         details={"rules": found})


@resource("SC-7.1", "security_list", "network_security_group")
def check_sc_7_1(item, ctx):
    """No ingress from the internet on all ports or all protocols."""
    found = [r for r in _public_ingress(item) if r.get("protocol") in ("all", "tcp", "udp") and _all_ports(r)]
    if found:
        return Violation(f"{_kind(item)} {item['name']} allows every port from the internet", details={"rules": found})


@resource("SC-7.5", "security_list", "network_security_group")
def check_sc_7_5(item, ctx):
    """No egress to the internet on all protocols."""
    found = [r for r in item.get("egress_rules") or [] if r.get("destination") in OPEN_TO_WORLD and r.get("protocol") == "all"]
    if found:
        return Violation(f"{_kind(item)} {item['name']} allows all outbound traffic to the internet", details={"rules": found})


# ---------------------------------------------------------------- SC-7 exposure of workloads
@resource("SC-7.2", "compute_instance")
def check_sc_7_2(instance, ctx):
    """Instances have no public IP (allow_name_regex names the exceptions)."""
    allow = setting(ctx, "SC-7.2", "allow_name_regex")
    if instance.get("has_public_ip") and not (allow and re.search(allow, instance.get("name") or "")):
        return Violation(f"Instance {instance['name']} has public IP {', '.join(instance.get('public_ips') or [])}",
                         details={"public_ips": instance.get("public_ips"), "subnets": instance.get("subnet_names")})


@resource("SC-7.3", "db_system")
def check_sc_7_3(db, ctx):
    """DB systems sit in private subnets."""
    if db.get("lifecycle_state") not in GONE and db.get("subnet_is_public"):
        return Violation(f"DB system {db['name']} is in public subnet {db.get('subnet_name')}",
                         details={"subnet_is_public": db["subnet_is_public"], "subnet_id": db.get("subnet_id")})


@resource("SC-7.4", "oke_cluster")
def check_sc_7_4(cluster, ctx):
    """OKE clusters use a private Kubernetes API endpoint."""
    if cluster.get("has_public_endpoint"):
        return Violation(f"OKE cluster {cluster['name']} has a public Kubernetes API endpoint",
                         details={"api_subnet": cluster.get("api_subnet_name"), "api_nsg_ids": cluster.get("api_nsg_ids")})


def waf_protected_load_balancers(ctx, region: str) -> set[str]:
    """Load balancer OCIDs with an ACTIVE web app firewall in the region (cached for the scan)."""
    def load():
        waf = ctx.client(oci.waf.WafClient, region=region)
        return {fw.load_balancer_id for cid in _compartments(ctx)
                for fw in ctx.list_all(waf.list_web_app_firewalls, cid)
                if fw.lifecycle_state == "ACTIVE" and getattr(fw, "load_balancer_id", None)}
    return _cached(ctx, "nist_waf", region, load)


@resource("SC-7.6", "load_balancer")
def check_sc_7_6(lb, ctx):
    """Public load balancers have a WAF attached."""
    if lb.get("is_public") and lb["id"] not in waf_protected_load_balancers(ctx, lb.get("region") or ctx.region):
        return Violation(f"Public load balancer {lb['name']} has no web application firewall",
                         details={"public_ips": lb.get("public_ips")})


# ---------------------------------------------------------------- SC-8 transmission
@resource("SC-8.1", "load_balancer")
def check_sc_8_1(lb, ctx):
    """Load balancer HTTP listeners use TLS."""
    if lb.get("has_unencrypted_listener"):
        plain = [x for x in lb.get("listeners") or [] if not x.get("ssl_enabled")]
        return Violation(f"Load balancer {lb['name']} has listeners without TLS", details={"listeners": plain})


@resource("SC-8.2", "autonomous_database")
def check_sc_8_2(adb, ctx):
    """A public Autonomous Database requires mutual TLS."""
    if adb.get("lifecycle_state") in GONE or adb.get("is_dedicated"):
        return None
    if adb.get("is_publicly_accessible") and adb.get("is_mtls_connection_required") is False:
        return Violation(f"Autonomous Database {adb['name']} has a public endpoint and does not require mTLS",
                         details={"is_publicly_accessible": True, "is_mtls_connection_required": False})


def weak_tls(name: str, ssl, weak_suites) -> dict | None:
    if ssl is None:
        return None
    protocols = set(getattr(ssl, "protocols", None) or [])
    suite = getattr(ssl, "cipher_suite_name", None)
    bad = sorted(protocols & WEAK_PROTOCOLS)
    if bad or suite in weak_suites:
        return {"name": name, "weak_protocols": bad, "cipher_suite": suite}
    return None


@resource("SC-8.3", "load_balancer")
def check_sc_8_3(lb, ctx):
    """TLS listeners and backend sets allow only TLS 1.2+ and modern cipher suites."""
    weak_suites = set(setting(ctx, "SC-8.3", "weak_suites"))
    client = ctx.client(oci.load_balancer.LoadBalancerClient, region=lb.get("region"))
    data = client.get_load_balancer(lb["id"]).data
    found = [w for w in (weak_tls(f"listener {n}", x.ssl_configuration, weak_suites) for n, x in (data.listeners or {}).items()) if w]
    found += [w for w in (weak_tls(f"backend set {n}", x.ssl_configuration, weak_suites)
                          for n, x in (data.backend_sets or {}).items()) if w]
    if found:
        return Violation(f"Load balancer {lb['name']} allows deprecated TLS versions or weak ciphers", details={"weak": found})
