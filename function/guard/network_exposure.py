"""Compare public ingress allowed by an OCI security list or network security group."""
from collections import defaultdict
from ipaddress import collapse_addresses, ip_network

OPERATIONS = {"CreateSecurityList", "UpdateSecurityList", "AddNetworkSecurityGroupSecurityRules",
              "UpdateNetworkSecurityGroupSecurityRules"}
ADMIN = {22, 3389, 1521, 5432}
SENSITIVE = {21, 23, 135, 139, 445, 1433, 2375, 2379, 3306, 5900, 5985, 6379, 6443,
             4444, 5555, 6667, 8888, 9000, 9200, 11211, 27017, 31337, 1522, 2049, 2376, 5601, 7001, 10250}
ALL = (0, 65535)


def coverage(rules):
    by_protocol = defaultdict(list)
    for row in rules:
        if not isinstance(row, dict) or row.get("direction", "INGRESS") != "INGRESS":
            continue
        if row.get("sourceType", "CIDR_BLOCK") != "CIDR_BLOCK":
            continue
        try:
            network = ip_network(row.get("source"))
        except (ValueError, TypeError):
            continue
        proto = str(row.get("protocol", "")).lower()
        if proto != "all" and not (proto.isdecimal() and len(proto) <= 3 and int(proto) <= 255):
            continue
        ports = ALL
        if proto in ("6", "17"):
            options = row.get("tcpOptions" if proto == "6" else "udpOptions") or {}
            if not isinstance(options, dict):
                continue
            span = options.get("destinationPortRange")
            if span is not None:
                if not isinstance(span, dict):
                    continue
                ports = (span.get("min"), span.get("max"))
                if not all(type(p) is int for p in ports) or not 0 <= ports[0] <= ports[1] <= 65535:
                    continue
        by_protocol[network.version, proto].append((network, ports))
    result = defaultdict(list)
    for (version, proto), entries in by_protocol.items():
        bounds = sorted({point for _, (low, high) in entries for point in (low, high + 1)})
        for low, stop in zip(bounds, bounds[1:]):
            networks = [net for net, (first, last) in entries if first <= low <= last]
            if any(net.prefixlen == 0 for net in collapse_addresses(networks)):
                result["0.0.0.0/0" if version == 4 else "::/0", proto].append((low, stop - 1))
    return result


def merged(ranges):
    result = []
    for start, end in sorted(ranges):
        if result and start <= result[-1][1] + 1:
            result[-1] = (result[-1][0], max(end, result[-1][1]))
        else:
            result.append((start, end))
    return result


def additions(start, end, previous):
    for low, high in previous:
        if low > end:
            break
        if low > start:
            yield start, low - 1
        start = max(start, high + 1)
    if start <= end:
        yield start, end


def assess(operation, before, after):
    field = "ingressSecurityRules" if "SecurityList" in operation else "securityRules"
    rows = after.get(field)
    previous = before.get(field)
    if not isinstance(rows, list) or (operation.startswith("Update") and not isinstance(previous, list)):
        return None
    old, current = coverage(previous or []), coverage(rows)
    ranked = []
    for (source, proto), ranges in sorted(current.items()):
        if old.get((source, "all")) or (proto != "all" and current.get((source, "all"))):
            continue
        prior = merged(old.get((source, proto), []))
        for start, end in merged(ranges):
            for low, high in additions(start, end, prior):
                rule = 36
                label = {"6":"TCP", "17":"UDP", "all":"all IP protocols"}.get(proto, f"IP protocol {proto}")
                if proto in ("6", "17"):
                    span = str(low) if low == high else f"{low}–{high}"
                    label += f" destination {span}"
                    if (start, end) == ALL:
                        rule = 37
                        label += " (resulting rule set allows every destination port)"
                    elif (proto == "6" and any(low <= p <= high for p in ADMIN)) or (proto == "17" and low <= 3389 <= high):
                        rule = 27
                    elif any(low <= p <= high for p in SENSITIVE) or high - low >= 1023:
                        rule = 38
                elif proto == "all":
                    rule = 37
                ranked.append((rule, f"{source} → {label}"))
    if ranked:
        priority = {36:0, 38:1, 27:2, 37:3}
        strongest = max((r for r, _ in ranked), key=priority.get)
        ordered = sorted(ranked, key=lambda pair: -priority[pair[0]])
        evidence = [text for _, text in ordered[:24]]
        if len(ordered) > 24:
            evidence.append(f"{len(ordered)-24} additional changes in the Audit record")
        return f"AD-{strongest:03}", evidence
