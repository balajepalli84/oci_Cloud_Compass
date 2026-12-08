"""CIS section 2: Networking. Logic follows Oracle's CIS reports script (cis_reports.py)."""
from __future__ import annotations

from .registry import OPEN_TO_WORLD, Violation, resource

DEFAULT_LIST_PREFIX = "Default Security List for "
ADB_GONE = {"TERMINATED", "TERMINATING", "UNAVAILABLE"}


def world_open_ports(rules, port: int) -> list[dict]:
    """Ingress rules from anywhere that admit TCP traffic on `port` (all protocols counts)."""
    return [r for r in rules or [] if r.get("source") in OPEN_TO_WORLD and r.get("protocol") in ("tcp", "all")
            and (r.get("port_min") is None or r["port_min"] <= port <= r["port_max"])]


def _port_check(item, port, kind):
    found = world_open_ports(item.get("ingress_rules"), port)
    if found:
        return Violation(f"{kind} {item['name']} allows port {port} from the internet", details={"rules": found})


@resource("2.1", "security_list")
def check_2_1(sl, ctx):
    """No security list allows ingress from 0.0.0.0/0 to port 22."""
    return _port_check(sl, 22, "Security list")


@resource("2.2", "security_list")
def check_2_2(sl, ctx):
    """No security list allows ingress from 0.0.0.0/0 to port 3389."""
    return _port_check(sl, 3389, "Security list")


@resource("2.3", "network_security_group")
def check_2_3(nsg, ctx):
    """No network security group allows ingress from 0.0.0.0/0 to port 22."""
    return _port_check(nsg, 22, "Network security group")


@resource("2.4", "network_security_group")
def check_2_4(nsg, ctx):
    """No network security group allows ingress from 0.0.0.0/0 to port 3389."""
    return _port_check(nsg, 3389, "Network security group")


@resource("2.5", "security_list")
def check_2_5(sl, ctx):
    """A VCN's default security list allows nothing from or to anywhere except ICMP."""
    if not (sl.get("name") or "").startswith(DEFAULT_LIST_PREFIX):
        return None
    found = [r for r in sl.get("ingress_rules") or [] if r.get("source") in OPEN_TO_WORLD]
    found += [r for r in sl.get("egress_rules") or [] if r.get("destination") in OPEN_TO_WORLD and r.get("protocol") != "icmp"]
    if found:
        return Violation(f"Default security list {sl['name']} has rules open to the internet", details={"rules": found})


@resource("2.6", "integration_instance")
def check_2_6(instance, ctx):
    """Oracle Integration Cloud access is restricted to allowed sources."""
    details = instance.get("network_endpoint_details")
    if not details:
        return Violation(f"Integration instance {instance['name']} accepts traffic from any source")
    if any(cidr in str(details) for cidr in OPEN_TO_WORLD):
        return Violation(f"Integration instance {instance['name']} allows 0.0.0.0/0", details={"allowed_ips": instance.get("allowed_ips")})


@resource("2.7", "analytics_instance")
def check_2_7(instance, ctx):
    """Oracle Analytics Cloud access is restricted to allowed sources or deployed in a VCN."""
    if (instance.get("network_endpoint_type") or "").upper() != "PUBLIC":
        return None
    allowed = instance.get("whitelisted_ips") or []
    if not allowed or OPEN_TO_WORLD & set(allowed):
        return Violation(f"Analytics instance {instance['name']} has a public endpoint open to any source",
                         details={"whitelisted_ips": allowed})


@resource("2.8", "autonomous_database")
def check_2_8(adb, ctx):
    """Autonomous Database (serverless) access is restricted or deployed in a VCN."""
    if adb.get("lifecycle_state") in ADB_GONE or adb.get("is_dedicated"):
        return None
    allowed = adb.get("whitelisted_ips") or []
    if not allowed and not adb.get("subnet_id"):
        return Violation(f"Autonomous Database {adb['name']} is reachable from any source")
    if any(cidr in str(value) for value in allowed for cidr in OPEN_TO_WORLD):
        return Violation(f"Autonomous Database {adb['name']} allows 0.0.0.0/0", details={"whitelisted_ips": allowed})
