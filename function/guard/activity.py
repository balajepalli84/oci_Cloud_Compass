"""Saved Activity preferences and Audit field extraction."""
import json
import re

SETTINGS = "activity-settings.json"
GLOBAL_FIELDS = "All activity"
FIELD = re.compile(r"[A-Za-z0-9_:-]+(?:\.[A-Za-z0-9_:-]+)*")


def read_settings(store):
    policy, etag = read_policy(store)
    return policy.get("categories", {}), etag


def read_policy(store):
    raw, etag = store.get_with_etag(SETTINGS)
    return (json.loads(raw) if raw else {}), etag


def global_fields(settings):
    return set().union(*settings.values())


def current_ignored_fields(settings, legacy=(), transitions=None):
    fields = global_fields(settings) | set(legacy)
    for field, changes in (transitions or {}).items():
        if changes:
            (fields.add if changes[-1]["ignored"] else fields.discard)(field)
    return fields


def update_global_fields(settings, paths, selected):
    """Replace the selected paths globally, preserving other saved preferences."""
    if not set(selected).issubset(paths):
        raise ValueError("Choose fields from the displayed changes.")
    edited = set(paths)
    result = {name: [path for path in fields if path not in edited] for name, fields in settings.items()}
    result[GLOBAL_FIELDS] = parse_fields(result.get(GLOBAL_FIELDS, []) + selected)
    return {name: fields for name, fields in result.items() if fields}


def parse_fields(fields):
    if not isinstance(fields, list) or len(fields) > 100:
        raise ValueError("Enter up to 100 comma-separated field paths.")
    if any(not isinstance(field, str) or len(field) > 200 or not FIELD.fullmatch(field) for field in fields):
        raise ValueError("Use exact field names or dotted paths, without wildcards.")
    return list(dict.fromkeys(fields))


def audit_dict(value, default=None):
    # Identity Domains may encode both the event and its values as JSON strings.
    for _ in range(3):
        if isinstance(value, dict):
            return value
        if not isinstance(value, str) or len(value) > 200_000:
            break
        try:
            value = json.loads(value)
        except ValueError:
            break
    return default


def identity_values(details):
    event = {**audit_dict(details.get("auditEventMapValue"), {}), **details}
    return event, audit_dict(event.get("adminValuesRemoved")), audit_dict(event.get("adminValuesAdded"))


NETWORK_RULE_FIELDS = {"ingresssecurityrules", "egresssecurityrules", "securityrules", "ingressrules", "egressrules"}
PROTOCOL_NAMES = {"1": "ICMP", "6": "TCP", "17": "UDP", "58": "ICMPv6", "all": "All protocols"}
PORT_NAMES = {22: "SSH", 80: "HTTP", 443: "HTTPS", 1521: "Oracle Database", 3389: "RDP"}
PUBLIC_CIDRS = {"0.0.0.0/0": "Any IPv4 (0.0.0.0/0)", "::/0": "Any IPv6 (::/0)"}


def network_rule_field(path):
    return any(part.replace("_", "").lower().removesuffix("[]") in NETWORK_RULE_FIELDS for part in path.split("."))


def _rule_value(record, camel, snake):
    return record.get(camel) if camel in record else record.get(snake)


def _rule_summary(rule):
    if not isinstance(rule, dict) or rule.get("protocol") in (None, ""):
        return None
    protocol = str(rule["protocol"]).lower()
    label = PROTOCOL_NAMES.get(protocol, f"Protocol {protocol}")
    endpoints = []
    for field in ("source", "destination"):
        if isinstance(rule.get(field), str) and rule[field]:
            value = rule[field][:240]
            endpoints.append(f"{field.title()} {PUBLIC_CIDRS.get(value, value)}")
    label = " · ".join([label, *endpoints])
    if protocol in ("6", "17"):
        name = "tcp" if protocol == "6" else "udp"
        options = _rule_value(rule, f"{name}Options", f"{name}_options")
        if isinstance(options, dict):
            for side in ("source", "destination"):
                span = _rule_value(options, f"{side}PortRange", f"{side}_port_range")
                if not isinstance(span, dict):
                    continue
                low, high = span.get("min"), span.get("max")
                if type(low) is int and type(high) is int and 0 <= low <= high <= 65535:
                    port = str(low) if low == high else f"{low}–{high}"
                    service = PORT_NAMES.get(low) if low == high and side == "destination" else None
                    label += f" · {side.title()} port {port}" + (f" ({service})" if service else "")
    elif protocol in ("1", "58"):
        options = _rule_value(rule, "icmpOptions", "icmp_options")
        if isinstance(options, dict):
            for name in ("type", "code"):
                if type(options.get(name)) is int:
                    label += f" · {name.title()} {options[name]}"
    stateless = _rule_value(rule, "isStateless", "is_stateless")
    if isinstance(stateless, bool):
        label += " · Stateless" if stateless else " · Stateful"
    return label


def summarize_network_rule_change(row):
    """Format recorded rule values without exposing any hidden fields."""
    if row.get("values_hidden") or not network_rule_field(row.get("path", "")):
        return {}
    summaries = {}
    for side in ("before", "after"):
        value = row.get(side)
        rules = value if isinstance(value, list) else [value]
        items = [summary for rule in rules[:12] if (summary := _rule_summary(rule))]
        if items:
            summaries[side] = {"items": items, "remaining": max(0, len(rules) - 12)}
    return summaries
