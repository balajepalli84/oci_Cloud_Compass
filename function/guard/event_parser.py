"""Normalize Audit and Events service records before dispatch."""
from __future__ import annotations

import json
import re

from .activity import identity_values
from .changes import iso, parse_ts


def _d(o, k) -> dict:
    v = o.get(k) if isinstance(o, dict) else None
    return v if isinstance(v, dict) else {}


def entries_of(payload) -> list:
    """Connector Hub sends a JSON list; tests and replays may wrap it in {"events": [...]}."""
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for k in ("events", "entries", "logs"):
            if isinstance(payload.get(k), list):
                return payload[k]
        return [payload] if payload else []
    return []


def parse_entry(raw) -> dict | None:
    """One Audit log entry (Connector Hub) or Events-service message -> the normalized event shape used
    by the Audit-API path. Returns None for anything that is not an API event."""
    if not isinstance(raw, dict):
        return None
    d = _d(raw, "data")
    ident, req, resp, add = _d(d, "identity"), _d(d, "request"), _d(d, "response"), _d(d, "additionalDetails")
    etype = str(raw.get("type") or raw.get("eventType") or "")
    name = str(d.get("eventName") or "")
    if not etype and not name:
        return None
    when = parse_ts(raw.get("time") or raw.get("eventTime") or d.get("eventTime"))
    action = req.get("action")
    is_audit = bool(ident or (raw.get("specversion") and _d(raw, "oracle")))
    state = _d(d, "stateChange")
    details = {k: v for k, v in add.items() if isinstance(v, str)}
    if is_audit and name == "LaunchInstance":
        params = _d(req, "parameters")
        for source in (params, add):
            config = _d(source, "shapeConfig")
            for key in ("shape", "ocpus", "memoryInGBs", "gpus"):
                value = config.get(key, source.get(key))
                if isinstance(value, list) and len(value) == 1:
                    value = value[0]
                if type(value) in (int, float, str):
                    details[key] = value
    if is_audit and name == "AddNetworkSecurityGroupSecurityRules" and not _d(state, "current").get("securityRules"):
        rules = _d(req, "parameters").get("securityRules")
        if isinstance(rules, list):
            state = {**state, "current": {**_d(state, "current"), "securityRules": [
                {k: row[k] for k in ("direction", "sourceType", "source", "protocol", "tcpOptions", "udpOptions") if k in row}
                for row in rules if isinstance(row, dict)]}}
    for key in ("auditEventMapValue", "adminValuesRemoved", "adminValuesAdded"):
        if isinstance(add.get(key), dict):
            details[key] = json.dumps(add[key], separators=(",", ":"))
    settings = {}
    params = _d(req, "parameters")
    for source in (add, _d(params, "shapeConfig"), params):
        for key in ("shape", "ocpus", "memoryInGBs", "gpus", "publicAccessType", "isPublic",
                    "regionName", "availabilityDomain", "lifecycleState", "quantity", "sizeInGBs"):
            value = source.get(key)
            if isinstance(value, list) and len(value) == 1:
                value = value[0]
            if isinstance(value, (str, int, float)):
                settings[key] = str(value)[:160]
    event = {
        "source": "audit-log" if is_audit else "events-service",
        "event_id": raw.get("id") or raw.get("eventID"),
        "event_time": iso(when) if when else None,
        "event_type": etype, "event_name": name,
        "resource_id": d.get("resourceId") or add.get("resourceId"),
        "resource_name": d.get("resourceName"),
        "action": str(action).upper() if action else None,
        "path": req.get("path"), "request_id": req.get("id"), "status": resp.get("status"),
        "compartment_id": d.get("compartmentId"),
        "details": details,
        "resource_settings": settings,
        "audit_context": {k: str(v)[:512] for k, v in {
            "caller_id": ident.get("callerId"), "compartment_name": d.get("compartmentName"),
            "grouping_id": d.get("eventGroupingId"), "response_time": resp.get("responseTime"),
        }.items() if isinstance(v, (str, int)) and v},
        **({"risk_state":state} if is_audit and state else {}),
        **({"state_change": state} if is_audit and all(isinstance(state.get(k), dict) for k in ("previous", "current")) else {}),
        "actor": {
            "principal_name": ident.get("principalName"), "principal_id": ident.get("principalId"),
            "auth_type": ident.get("authType"), "caller_name": ident.get("callerName"),
            "ip_address": ident.get("ipAddress"), "user_agent": ident.get("userAgent"),
        },
    }
    identity, _, _ = identity_values(details)
    event_id = str(identity.get("eventId") or "").lower()
    domain_op = {"admin.app.create.success":"createapp", "admin.app.update.success":"updateapp",
                 "admin.app.delete.success":"deleteapp", "admin.app.activated.success":"activateapp",
                 "admin.app.deactivated.success":"deactivateapp"}.get(event_id)
    api_op = {"createapp":"createapp", "patchapp":"updateapp", "putapp":"updateapp",
              "updateapp":"updateapp", "deleteapp":"deleteapp"}.get(name.lower())
    path = str(req.get("path") or "").split("?", 1)[0]
    target = re.search(r"/admin/v1/Apps(?:/([^/]+))?/?$", path, re.I)
    success = re.fullmatch(r"2[0-9]{2}", str(resp.get("status") or ""))
    if (domain_op and (success or resp.get("status") is None)) or (
            api_op and not event_id and success and (target or "identity" in etype.lower())):
        app_id = identity.get("adminResourceId") or (target.group(1) if target else None)
        rid = d.get("resourceId") or ""
        event.update(source="audit-log", app_operation=domain_op or api_op,
                     resource_id=rid if str(rid).lower().startswith(("ocid1.domainapp.", "ocid1.app.")) else app_id or rid,
                     resource_name=identity.get("adminResourceName") or d.get("resourceName"),
                     details={k:identity[k] for k in ("domainDisplayName","domainId","adminResourceId","eventId") if identity.get(k)})
        event.pop("risk_state", None)
        event.pop("state_change", None)
        event["actor"]["principal_name"] = identity.get("actorName") or event["actor"]["principal_name"]
        event["actor"]["principal_id"] = identity.get("actorId") or event["actor"]["principal_id"]
    return event
