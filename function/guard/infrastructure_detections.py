"""Audit-based network exposure and compute provisioning signals."""
import hashlib
import json

from . import compute_anomalies, network_exposure
from .alert_hub import publish

NETWORK = network_exposure.OPERATIONS
LAUNCH = {"LaunchInstance"}
RULES = (
    ("AD-027", "Administrative port opened to the internet", "HIGH", "T1686.001", NETWORK, None),
    ("AD-036", "New internet ingress allowed", "MEDIUM", "T1686.001", NETWORK, None),
    ("AD-037", "Unrestricted internet ingress allowed", "CRITICAL", "T1686.001", NETWORK, None),
    ("AD-038", "Sensitive port or broad range opened to the internet", "HIGH", "T1686.001", NETWORK, None),
    ("AD-039", "Large compute instance launched", "HIGH", "T1578.002", LAUNCH, None),
    ("AD-040", "Burst of compute instance launches", "HIGH", "T1578.002", LAUNCH, None),
)
CATALOG = {row[0]: row[1:4] for row in RULES}
REASONS = {
    "AD-027": "The firewall change newly permits internet ingress to a monitored administrative or database TCP port, or UDP port 3389 (RDP).",
    "AD-036": "A security list or network security group newly permits ingress from any IPv4 or IPv6 address.",
    "AD-037": "The resulting firewall rules permit all IP protocols or every destination port for TCP or UDP from the internet.",
    "AD-038": "The change exposes a monitored nonstandard or sensitive port, or at least 1,024 consecutive new destination ports, to the internet.",
    "AD-039": "The successful launch reports at least 32 OCPUs, 512 GiB of memory, one GPU, or a GPU shape. Unexpected capacity can incur substantial charges.",
    "AD-040": "The same principal launched at least five distinct instances in one compartment and region within ten minutes.",
}
NET_REVIEW = ["Check the source, protocol and destination ports against the approved change.",
              "Identify affected VNICs. Verify public addresses, routes, other applicable rules and listening services before concluding an endpoint is reachable."]
COMPUTE_REVIEW = ["Match the principal, region and launch times to a deployment, instance pool or autoscaling activity.",
                  "Verify the instance owners, shapes, images, tags and expected spend. Investigate unrecognized launches with the compartment owner."]


def record(store, event, op, before, after):
    def save(rule, identity, resource, stamp, eid, evidence, single=True):
        title, severity, technique = CATALOG[rule]
        key = hashlib.sha256(f"{rule}|{identity}".encode()).hexdigest()
        row = {k: event.get(k) for k in ("actor", "compartment_id", "region", "event_type")}
        if single:
            row.update({k: event.get(k) for k in ("resource_name", "request_id", "status", "action")})
        row.update(rule=rule, title=title, severity=severity, technique=technique, event_name=op,
                   event_id=eid, event_time=stamp, resource_id=resource, evidence=evidence,
                   reason=REASONS[rule], review=NET_REVIEW if op in NETWORK else COMPUTE_REVIEW)
        added = store.put_new(f"audit-detections/{stamp[:10]}/{rule}/{key}.json", json.dumps(row))
        publish(store, "audit-detections", key, title, f"{severity} · {rule} · {op}", stamp, links=[["detection",f"{stamp[:10]}/{rule}/{key}"]])
        return int(added)

    resource = event.get("resource_id")
    stamp, eid = event["event_time"], event["event_id"]
    if op in NETWORK:
        result = network_exposure.assess(op, before, after)
        return save(result[0], eid, resource, stamp, eid, result[1]) if result else 0
    if not isinstance(resource, str) or not resource.startswith("ocid1.instance."):
        return 0
    evidence = compute_anomalies.size_evidence(after, event.get("details") or {})
    count = save("AD-039", eid, resource, stamp, eid, evidence) if evidence else 0
    for key, match in compute_anomalies.burst_windows(store, event):
        _, last_resource, last_id, last_time = match[-1]
        evidence = [f"{when} · {rid} · Audit {audit}" for _, rid, audit, when in match]
        count += save("AD-040", key, last_resource, last_time, last_id, evidence, single=False)
    return count
