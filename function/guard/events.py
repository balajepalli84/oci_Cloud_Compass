"""Near-real-time change capture from OCI Audit events.

Audit log (_Audit_Include_Subcompartment)  ->  Connector Hub (optional log filter)  ->  this function

Connector Hub delivers batches of audit log entries as a JSON list. For every entry that is a
*successful change* to a tracked kind of resource (IAM users, groups and policies, security lists, network
security groups, KMS keys, internet gateways, buckets, Autonomous Databases, Cloud Guard) this handler

  1. works out which resource it concerns,
  2. fetches that resource's CURRENT configuration (one API call, not a scan),
  3. diffs it against the configuration recorded by the last scan or event,
  4. writes an immutable change record to the WORM history bucket and alerts on matching watches,

using the event's own principal and timestamp for "who" and "when". It reuses ChangeRecorder, so a
change seen here is never recorded again by the 3-hourly scan (the recorded state already holds it, and
record ids are deterministic, so even a race between the two cannot create a duplicate).

The event is only a *trigger*: the diff is always computed from fresh configuration. That is why a
duplicated, reordered or partially missing event stream cannot corrupt the history, and why anything
this path misses is still found by the scan.

Scope: the home region (Audit is regional and IAM events only exist there). Resources in other regions are
covered by the scan.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import secrets
import time
from collections import defaultdict
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import oci

from . import custom, plugins, status
from .ruleset import SEV_RANK
from .activity import current_ignored_fields, identity_values, read_policy
from .changes import AuditSource, ChangeRecorder, EventIndex, MUTATING, _succeeded, audit_field_diff, iso, parse_ts
from .collectors import REGISTRY
from .compartments import CompartmentNames, CompartmentTree
from .plugin_api import all_plugins
from .ruleset import ConfigError, RuleSet

log = logging.getLogger("guard.events")

# --------------------------------------------------------------------------- what counts
# Operation names are matched on the last part of the Audit event type
# (com.oraclecloud.virtualnetwork.updatesecuritylist -> "updatesecuritylist"), case-insensitively,
# and only for the services that own them, so an unrelated "UpdateUser" elsewhere is ignored.
USER_OPS = {
    "createuser", "updateuser", "deleteuser", "updateuserstate", "updateusercapabilities",
    "createorresetuipassword", "uploadapikey", "createapikey", "deleteapikey", "createauthtoken",
    "updateauthtoken", "deleteauthtoken", "createcustomersecretkey", "updatecustomersecretkey",
    "deletecustomersecretkey", "createswiftpassword", "updateswiftpassword", "deleteswiftpassword",
    "createmfatotpdevice", "activatemfatotpdevice", "deletemfatotpdevice", "generatetotpseed",
    "createoauthclientcredential", "deleteoauthclientcredential",
}
GROUP_OPS = {"creategroup", "updategroup", "deletegroup"}
POLICY_OPS = {"createpolicy", "updatepolicy", "deletepolicy"}
MEMBERSHIP_OPS = {"addusertogroup", "removeuserfromgroup"}
SECLIST_OPS = {"createsecuritylist", "updatesecuritylist", "deletesecuritylist"}
NSG_OPS = {"createnetworksecuritygroup", "updatenetworksecuritygroup", "deletenetworksecuritygroup",
           "addnetworksecuritygroupsecurityrules", "updatenetworksecuritygroupsecurityrules",
           "removenetworksecuritygroupsecurityrules"}
KEY_OPS = {"createkey", "updatekey", "enablekey", "disablekey", "schedulekeydeletion", "cancelkeydeletion",
           "createkeyversion", "schedulekeyversiondeletion", "cancelkeyversiondeletion", "importkey",
           "importkeyversion", "restorekeyfrombackup", "restorekeyfromobjectstore"}

IGW_OPS = {"createinternetgateway", "updateinternetgateway", "deleteinternetgateway"}
BUCKET_OPS = {"createbucket", "updatebucket", "deletebucket"}
ADB_OPS = {"createautonomousdatabase", "updateautonomousdatabase", "deleteautonomousdatabase"}
CLOUDGUARD_OPS = {"updateconfiguration"}

OCID_PREFIX = {"user": "ocid1.user.", "group": "ocid1.group.", "securitylist": "ocid1.securitylist.", "policy": "ocid1.policy.",
               "networksecuritygroup": "ocid1.networksecuritygroup.", "key": "ocid1.key.",
               "internetgateway": "ocid1.internetgateway.", "autonomousdatabase": "ocid1.autonomousdatabase.",
               "tenancy": "ocid1.tenancy."}
_OCID_RE = {k: re.compile(re.escape(p) + r"[A-Za-z0-9._-]+") for k, p in OCID_PREFIX.items()}


@dataclass(frozen=True)
class Spec:
    rtype: str
    services: tuple[str, ...]      # substrings of the service part of the event type
    ocid_kind: str | None          # which OCID in the event identifies the resource (None: full refresh)
    ops: frozenset[str]
    kind: str = "resource"         # resource | membership | refresh


SPECS = (
    Spec("iam_user", ("identity",), "user", frozenset(USER_OPS)),
    Spec("iam_group", ("identity",), "group", frozenset(GROUP_OPS)),
    Spec("iam_policy", ("identity",), "policy", frozenset(POLICY_OPS)),
    Spec("iam_group", ("identity",), None, frozenset(MEMBERSHIP_OPS), "membership"),
    Spec("iam_user", ("identity",), None, frozenset(MEMBERSHIP_OPS), "membership"),
    # Deleting a user removes them from their groups without a membership event of their own.
    Spec("iam_group", ("identity",), None, frozenset({"deleteuser"}), "refresh"),
    Spec("security_list", ("virtualnetwork", "core"), "securitylist", frozenset(SECLIST_OPS)),
    Spec("network_security_group", ("virtualnetwork", "core"), "networksecuritygroup", frozenset(NSG_OPS)),
    Spec("kms_key", ("key", "kms", "vault"), "key", frozenset(KEY_OPS)),
    Spec("internet_gateway", ("virtualnetwork", "core"), "internetgateway", frozenset(IGW_OPS)),
    Spec("object_storage_bucket", ("objectstorage",), "bucket", frozenset(BUCKET_OPS)),
    Spec("autonomous_database", ("database",), "autonomousdatabase", frozenset(ADB_OPS)),
    Spec("cloud_guard", ("cloudguard",), "tenancy", frozenset(CLOUDGUARD_OPS)),
)
HANDLED_TYPES = tuple(dict.fromkeys(s.rtype for s in SPECS))

# --------------------------------------------------------------------------- how each trigger reaches the function
# Every operation above is one "event trigger". Operations that the OCI Events service publishes under a known event type
# get their own Events rule (Terraform, one rule per trigger). Everything else, and every Audit-log alert, is delivered by
# the Audit-log connector, filtered to the exact event names. Both paths call the same function and are idempotent.
# Events rules are created only for types listed here (names confirmed in the Events reference); a wrong name would fail the apply.
EVENTS_PRODUCER = {"identity": "identitycontrolplane", "virtualnetwork": "virtualnetwork", "core": "virtualnetwork",
                   "key": "keymanagementservice", "objectstorage": "objectstorage"}
EVENTS_RULE_OPS = {
    "identitycontrolplane": {"createuser", "updateuser", "deleteuser", "updateuserstate", "updateusercapabilities", "creategroup",
                             "updategroup", "deletegroup", "addusertogroup", "removeuserfromgroup", "createpolicy", "updatepolicy",
                             "deletepolicy", "createauthtoken", "updateauthtoken", "deleteauthtoken", "uploadapikey", "deleteapikey"},
    "virtualnetwork": {"createsecuritylist", "updatesecuritylist", "deletesecuritylist", "createnetworksecuritygroup",
                       "updatenetworksecuritygroup", "deletenetworksecuritygroup", "addnetworksecuritygroupsecurityrules",
                       "updatenetworksecuritygroupsecurityrules", "removenetworksecuritygroupsecurityrules",
                       "createinternetgateway", "updateinternetgateway", "deleteinternetgateway"},
    "keymanagementservice": {"createkey", "updatekey", "enablekey", "disablekey", "schedulekeydeletion", "cancelkeydeletion"},
    "objectstorage": {"createbucket", "updatebucket", "deletebucket"},
}
# The Audit log's event name (data.eventName) for operations whose name is not simply the capitalised operation.
AUDIT_NAMES = {
    "createorresetuipassword": "CreateOrResetUIPassword", "createmfatotpdevice": "CreateMfaTotpDevice",
    "activatemfatotpdevice": "ActivateMfaTotpDevice", "deletemfatotpdevice": "DeleteMfaTotpDevice", "generatetotpseed": "GenerateTotpSeed",
    "createoauthclientcredential": "CreateOAuthClientCredential", "deleteoauthclientcredential": "DeleteOAuthClientCredential",
    "createapikey": "CreateApiKey", "createcustomersecretkey": "CreateCustomerSecretKey", "updatecustomersecretkey": "UpdateCustomerSecretKey",
    "deletecustomersecretkey": "DeleteCustomerSecretKey", "createswiftpassword": "CreateSwiftPassword",
    "updateswiftpassword": "UpdateSwiftPassword", "deleteswiftpassword": "DeleteSwiftPassword",
    "createkeyversion": "CreateKeyVersion", "schedulekeyversiondeletion": "ScheduleKeyVersionDeletion",
    "cancelkeyversiondeletion": "CancelKeyVersionDeletion", "importkey": "ImportKey", "importkeyversion": "ImportKeyVersion",
    "restorekeyfrombackup": "RestoreKeyFromBackup", "restorekeyfromobjectstore": "RestoreKeyFromObjectStore",
    "createautonomousdatabase": "CreateAutonomousDatabase", "updateautonomousdatabase": "UpdateAutonomousDatabase",
    "deleteautonomousdatabase": "DeleteAutonomousDatabase", "updateconfiguration": "UpdateConfiguration",
    # Operations the Events service also publishes. When every trigger is delivered through the Audit log, these are the
    # names the Audit log filter (data.eventName) must match, so they are spelled exactly as the API operations are.
    "createuser": "CreateUser", "updateuser": "UpdateUser", "deleteuser": "DeleteUser", "updateuserstate": "UpdateUserState",
    "updateusercapabilities": "UpdateUserCapabilities", "creategroup": "CreateGroup", "updategroup": "UpdateGroup",
    "deletegroup": "DeleteGroup", "addusertogroup": "AddUserToGroup", "removeuserfromgroup": "RemoveUserFromGroup",
    "createpolicy": "CreatePolicy", "updatepolicy": "UpdatePolicy", "deletepolicy": "DeletePolicy",
    "createauthtoken": "CreateAuthToken", "updateauthtoken": "UpdateAuthToken", "deleteauthtoken": "DeleteAuthToken",
    "uploadapikey": "UploadApiKey", "deleteapikey": "DeleteApiKey",
    "createsecuritylist": "CreateSecurityList", "updatesecuritylist": "UpdateSecurityList", "deletesecuritylist": "DeleteSecurityList",
    "createnetworksecuritygroup": "CreateNetworkSecurityGroup", "updatenetworksecuritygroup": "UpdateNetworkSecurityGroup",
    "deletenetworksecuritygroup": "DeleteNetworkSecurityGroup",
    "addnetworksecuritygroupsecurityrules": "AddNetworkSecurityGroupSecurityRules",
    "updatenetworksecuritygroupsecurityrules": "UpdateNetworkSecurityGroupSecurityRules",
    "removenetworksecuritygroupsecurityrules": "RemoveNetworkSecurityGroupSecurityRules",
    "createinternetgateway": "CreateInternetGateway", "updateinternetgateway": "UpdateInternetGateway",
    "deleteinternetgateway": "DeleteInternetGateway",
    "createkey": "CreateKey", "updatekey": "UpdateKey", "enablekey": "EnableKey", "disablekey": "DisableKey",
    "schedulekeydeletion": "ScheduleKeyDeletion", "cancelkeydeletion": "CancelKeyDeletion",
    "createbucket": "CreateBucket", "updatebucket": "UpdateBucket", "deletebucket": "DeleteBucket",
}
def _audit_name(op: str) -> str:
    if op in AUDIT_NAMES:
        return AUDIT_NAMES[op]
    return op[:1].upper() + op[1:]      # operations that are one word per verb+noun; multi-word ones are in the table above


def event_triggers() -> list[dict]:
    """Every event trigger the function understands, with how it is delivered. Terraform reads the generated
    terraform/events.json (scripts/gen_event_triggers.py), so there is one source of truth: SPECS above."""
    by_op: dict[tuple, dict] = {}
    for sp in SPECS:
        if sp.kind == "refresh":
            continue
        service = sp.services[0]
        producer = EVENTS_PRODUCER.get(service)
        for op in sorted(sp.ops):
            t = by_op.setdefault((service, op), {
                "operation": op, "label": LABELS.get(op, op), "resource_types": [], "audit_event_name": _audit_name(op),
                "via": "events" if producer and op in EVENTS_RULE_OPS.get(producer, ()) else "audit",
                "event_type": f"com.oraclecloud.{producer}.{op}" if producer and op in EVENTS_RULE_OPS.get(producer, ()) else None})
            if sp.rtype not in t["resource_types"]:
                t["resource_types"].append(sp.rtype)
    by_op["compartments", "createregionsubscription"] = {
        "operation": "createregionsubscription", "label": "Region subscription requested",
        "resource_types": [], "audit_event_name": "CreateRegionSubscription", "via": "audit", "event_type": None}
    # Resource configuration updates can affect any field used by a scan rule.
    for name in ("CreateApp", "PatchApp", "PutApp", "UpdateApp", "DeleteApp", "ResetAppClientSecret", "RegenerateAppClientSecret", "CreateAppClientSecretRegenerator", "GetAppClientSecretRegenerator", "CreateQuota", "UpdateQuota", "DeleteQuota", "CreateLimitsIncreaseRequest", "UpdateInstance", "UpdateVolume", "UpdateBootVolume", "UpdateVcn", "UpdateSubnet", "UpdateCluster", "UpdateGateway", "UpdateDbSystem", "UpdateDomain", "UpdateIntegrationInstance", "UpdateAnalyticsInstance", "UpdateFileSystem", "UpdateCompartment", "UpdateLoadBalancer", "UpdateVault", "UpdateSecret"):
        by_op["resource", name] = {"operation": name.lower(), "label": name, "resource_types": [],
                                   "audit_event_name": name, "via": "audit", "event_type": None}
    return sorted(by_op.values(), key=lambda t: (t["via"], t["operation"]))


@dataclass
class Hit:
    spec: Spec
    event: dict
    rid: str | None      # resource OCID (None for membership events and full refreshes)


# --------------------------------------------------------------------------- parsing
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
    from .audit_alerts import DOMAIN_EVENTS
    if is_audit and event_id in DOMAIN_EVENTS and (resp.get("status") is None or re.fullmatch(r"2[0-9]{2}", str(resp["status"]))):
        event["event_name"] = DOMAIN_EVENTS[event_id]
        event["domain_success"] = True
        event["resource_name"] = identity.get("adminResourceName") or event["resource_name"]
        event["resource_id"] = event["resource_id"] or identity.get("adminResourceId")
        event["actor"]["principal_name"] = identity.get("actorName") or event["actor"]["principal_name"]
        event["actor"]["principal_id"] = identity.get("actorId") or event["actor"]["principal_id"]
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


def _op_of(ev: dict) -> tuple[str, str]:
    """(service, operation) from 'com.oraclecloud.<service>.<operation>[.begin|.end]'."""
    parts = [p for p in ev["event_type"].lower().split(".") if p]
    if parts and parts[-1] in ("begin", "end") and len(parts) > 3:
        parts = parts[:-1]
    service = parts[2] if len(parts) > 3 else ""
    op = parts[-1] if parts else ""
    if not op or op == service:
        op = ev["event_name"].lower()
    return service, op


_BUCKET_PATH = re.compile(r"/n/[^/]+/b/([^/?]+)")


def find_bucket_name(ev: dict) -> str | None:
    """A bucket is named in the event (resourceId or request path '/n/<namespace>/b/<bucket>', or the details)."""
    for text in [ev.get("resource_id"), ev.get("path")]:
        m = _BUCKET_PATH.search(str(text or ""))
        if m:
            return m.group(1)
    details = ev.get("details") or {}
    return details.get("bucketName") or details.get("bucket_name") or ev.get("resource_name") or None


def find_ocid(kind: str, ev: dict) -> str | None:
    """The resource OCID of the wanted kind: from resourceId, the request path or the details."""
    if kind == "bucket":
        return find_bucket_name(ev)
    rx = _OCID_RE[kind]
    if kind == "tenancy" and rx.search(str(ev.get("compartment_id") or "")):
        return rx.search(ev["compartment_id"]).group(0)
    for text in [ev.get("resource_id"), ev.get("path"), *ev.get("details", {}).values()]:
        m = rx.search(text or "")
        if m:
            return m.group(0)
    return None


def classify(ev: dict) -> list[Hit]:
    """Which tracked resources does this event concern? Empty for reads, failures and everything else."""
    if ev["action"] is not None and ev["action"] not in MUTATING:
        return []
    if not _succeeded(ev["status"]):
        return []
    service, op = _op_of(ev)
    hits = []
    for spec in SPECS:
        if op in spec.ops and any(s in service for s in spec.services):
            rid = find_ocid(spec.ocid_kind, ev) if spec.ocid_kind else None
            if spec.ocid_kind and rid is None and spec.kind == "resource" and spec.ocid_kind != "group":
                continue    # cannot tell which resource: leave it to the scan
            hits.append(Hit(spec, ev, rid))
    return hits


# --------------------------------------------------------------------------- activity ledger
# Who did what and when, kept for every successful security-relevant API call, even when it leaves no
# configuration difference to diff (resetting a console password, creating an API key, adding an MFA device).
_USER_LIFECYCLE = {"createuser", "updateuser", "deleteuser"}
CATEGORIES = (
    ("Limits and quotas", ("limit","quota","support","governance"), {"createquota","updatequota","deletequota","createlimitsincreaserequest","createlimitincreaserequest","createservicelimitincreaserequest","requestservicelimitincrease"}),
    ("Region subscriptions", ("compartments", "identity"), {"createregionsubscription"}),
    ("Password & credentials", ("identity",), frozenset(USER_OPS) - _USER_LIFECYCLE),
    ("Users & groups", ("identity",), frozenset(_USER_LIFECYCLE | GROUP_OPS | MEMBERSHIP_OPS)),
    ("IAM policies", ("identity",), frozenset(POLICY_OPS)),
    ("Network security", ("virtualnetwork", "core"), frozenset(SECLIST_OPS | NSG_OPS)),
    ("Encryption keys", ("key", "kms", "vault"), frozenset(KEY_OPS)),
    ("Internet gateways", ("virtualnetwork", "core"), frozenset(IGW_OPS)),
    ("Object Storage", ("objectstorage",), frozenset(BUCKET_OPS)),
    ("Databases", ("database",), frozenset(ADB_OPS)),
    ("Cloud Guard", ("cloudguard",), frozenset(CLOUDGUARD_OPS)),
)
LABELS = {
    "createorresetuipassword": "Console password created or reset", "updateusercapabilities": "User permissions to use credentials changed",
    "updateuserstate": "User blocked or unblocked", "uploadapikey": "API key added", "createapikey": "API key added",
    "deleteapikey": "API key deleted", "createauthtoken": "Auth token created", "updateauthtoken": "Auth token updated",
    "deleteauthtoken": "Auth token deleted", "createcustomersecretkey": "Customer secret key created",
    "deletecustomersecretkey": "Customer secret key deleted", "createswiftpassword": "Swift password created",
    "createmfatotpdevice": "MFA device registration started", "activatemfatotpdevice": "MFA device activated",
    "deletemfatotpdevice": "MFA device removed", "generatetotpseed": "MFA seed generated",
    "createapp": "Application created", "updateapp": "Application updated", "deleteapp": "Application deleted",
    "activateapp": "Application activated", "deactivateapp": "Application deactivated",
    "createuser": "User created", "updateuser": "User updated", "deleteuser": "User deleted",
    "creategroup": "Group created", "updategroup": "Group updated", "deletegroup": "Group deleted",
    "addusertogroup": "User added to group", "removeuserfromgroup": "User removed from group",
    "createpolicy": "Policy created", "updatepolicy": "Policy updated", "deletepolicy": "Policy deleted",
    "createsecuritylist": "Security list created", "updatesecuritylist": "Security list updated",
    "deletesecuritylist": "Security list deleted", "createnetworksecuritygroup": "Network security group created",
    "updatenetworksecuritygroup": "Network security group updated", "deletenetworksecuritygroup": "Network security group deleted",
    "addnetworksecuritygroupsecurityrules": "NSG rules added", "updatenetworksecuritygroupsecurityrules": "NSG rules updated",
    "removenetworksecuritygroupsecurityrules": "NSG rules removed", "schedulekeydeletion": "Key scheduled for deletion",
    "cancelkeydeletion": "Key deletion cancelled", "disablekey": "Key disabled", "enablekey": "Key enabled",
    "createkey": "Key created", "updatekey": "Key updated",
    "createinternetgateway": "Internet gateway created", "updateinternetgateway": "Internet gateway updated",
    "deleteinternetgateway": "Internet gateway deleted", "createbucket": "Bucket created", "updatebucket": "Bucket updated",
    "deletebucket": "Bucket deleted", "createautonomousdatabase": "Autonomous Database created",
    "updateautonomousdatabase": "Autonomous Database updated", "deleteautonomousdatabase": "Autonomous Database deleted",
    "updateconfiguration": "Cloud Guard configuration updated",
}


def activity_category(ev: dict) -> tuple[str, str] | None:
    """(category, operation) when this event belongs in the activity timeline."""
    if ev.get("app_operation"):
        return "Identity applications", ev["app_operation"]
    if ev["action"] is not None and ev["action"] not in MUTATING:
        return None
    service, op = _op_of(ev)
    if not _succeeded(ev["status"]) and op != "createregionsubscription":
        return None
    for name, services, ops in CATEGORIES:
        if op in ops and any(s in service for s in services):
            return name, op
    return None


_ANY_OCID = re.compile(r"ocid1\.[a-z0-9_]+\.[a-z0-9_-]+\.[a-z0-9_-]*\.[A-Za-z0-9._-]+")


def ocid_of(ev: dict) -> str | None:
    """The OCID of the resource an Audit event is about. resourceId is sometimes a name or a path (buckets, for
    example) and the OCID is in the request path or details, so look in all three; None if there is none."""
    for text in [ev.get("resource_id"), ev.get("path"), *(ev.get("details") or {}).values()]:
        m = _ANY_OCID.search(str(text or ""))
        if m:
            return m.group(0)
    return None


def activity_record(ev: dict, category: str, op: str, paths: dict | None = None, ignored=()) -> tuple[str, dict]:
    when = ev.get("event_time") or iso(datetime.now(timezone.utc))
    eid = ev.get("event_id") or hashlib.sha1(f"{ev.get('request_id')}|{op}|{when}|{ev.get('resource_id')}".encode()).hexdigest()[:24]
    key = f"activity/dt={when[:10]}/{re.sub(r'[^A-Za-z0-9._-]', '_', str(eid))}.json"
    details = ev.get("details") or {}
    captured = dict(list(details.items())[:12])
    for field in ("auditEventMapValue", "adminValuesRemoved", "adminValuesAdded"):
        if field in details:
            captured[field] = details[field]
    rec = {
        "schema_version": 1, "kind": "activity", "event_id": eid, "event_time": when, "category": category,
        "operation": op, "event_name": ev.get("event_name") or op, "label": LABELS.get(op, ev.get("event_name") or op),
        "actor": ev.get("actor"),
        "resource": {"id": ev.get("resource_id") if ev.get("app_operation") else ocid_of(ev) or ev.get("resource_id"), "name": ev.get("resource_name"),
                     "compartment_id": ev.get("compartment_id"), "raw_id": ev.get("resource_id")},
        "request_id": ev.get("request_id"), "details": captured,
        "source": ev.get("source"),
    }
    context = {**(ev.get("audit_context") or {}), "method": ev.get("action"),
               "event_type": ev.get("event_type"), "status": ev.get("status")}
    rec["audit_context"] = {k: str(v)[:512] for k, v in context.items() if isinstance(v, (str, int)) and v}
    if ev.get("resource_settings"):
        rec["resource_settings"] = ev["resource_settings"]
    if op == "createregionsubscription":
        code = str(ev.get("status") or "")
        rec["details"]["response_status"] = code
        rec["label"] = ("Region subscription request accepted" if code.startswith("2")
                        else f"Region subscription attempt ({code or 'status unavailable'})")
    comparisons = []
    complete = True
    if state := ev.get("state_change"):
        comparisons.append(audit_field_diff(state["previous"], state["current"]))
    if category == "Users & groups":
        identity, before, after = identity_values(details)
        if "adminValuesRemoved" in identity or "adminValuesAdded" in identity:
            complete = before is not None and after is not None
        if before is not None and after is not None:
            comparisons.append(audit_field_diff(before, after))
    if comparisons:
        rec["audit_diff"] = comparisons[0]
        recorded = {row["path"] for diff in comparisons for row in diff}
        # Keep deletions and incomplete evidence visible.
        if complete and ev.get("source") == "audit-log" and op.startswith(("create", "update")) and recorded:
            fields = {path.removesuffix("[]") for path in recorded}
            rec["ignorable_fields"] = sorted(fields)
            if fields.issubset(ignored):
                rec.update(category=f"{category}-Ignored", base_category=category, ignored_fields=sorted(fields))
    if ev.get("region"):
        rec["region"] = ev["region"]
        rec["resource"]["region"] = ev["region"]
    if ev.get("actor_note"):
        rec["actor_note"] = ev["actor_note"]
    path = (paths or {}).get(ev.get("compartment_id"))
    if path:
        rec["compartment_path"] = path        # the name as of now, stored with the record (names can change later)
    return key, rec


def _has_actor(ev: dict) -> bool:
    a = ev.get("actor") or {}
    return bool(a.get("principal_name") or a.get("principal_id"))


MAX_ACTOR_LOOKUPS = 8       # Audit API calls per batch; the rest are recorded with a note


def lookup_actor(svc, ev: dict) -> dict | None:
    """Who made the call, from the Audit log (Events-service messages carry no user). Best effort: Audit entries can
    lag a few minutes, so a miss is recorded with a note rather than retried."""
    ctx, when, comp = getattr(svc, "ctx", None), parse_ts(ev.get("event_time")), ev.get("compartment_id")
    if ctx is None or when is None or not comp:
        return None
    regions = [r for r in dict.fromkeys([ev.get("region"), getattr(ctx, "home_region", None), getattr(ctx, "default_region", None)]) if r]
    rid, req, eid = ev.get("resource_id"), ev.get("request_id"), ev.get("event_id")
    is_policy = _op_of(ev)[1] in POLICY_OPS
    for region in regions:
        try:
            found, _ = AuditSource(ctx).fetch(region, comp, when - timedelta(minutes=10), when + timedelta(minutes=10), max_pages=3)
        except Exception:  # noqa: BLE001
            log.warning("audit lookup failed in %s", region, exc_info=True)
            continue
        found = [e for e in found if _has_actor(e)]
        same = [e for e in found if (eid and e.get("event_id") == eid) or (req and e.get("request_id") == req)]
        if not same and not is_policy and rid:
            same = [e for e in found if e.get("resource_id") == rid or rid in (e.get("path") or "")]
        if same:
            same.sort(key=lambda e: abs(((parse_ts(e["event_time"]) or when) - when).total_seconds()))
            return same[0]["actor"]
    return None


def record_activity(svc, events: list[dict], paths: dict | None = None) -> int:
    """Append one immutable record per qualifying event (idempotent: the event id names the object)."""
    if svc.history_store is None:
        return 0
    written, lookups = 0, 0
    ignored = None
    for ev in events:
        hit = activity_category(ev)
        if hit is None:
            continue
        if ignored is None:
            try:
                policy, _ = read_policy(svc.config_store)
                rules = svc.config_store.get_json(svc.config_object) or {}
                legacy = (rules.get("change_tracking") or {}).get("activity_ignore_fields") or []
                ignored = current_ignored_fields(policy.get("categories", {}), legacy, policy.get("transitions"))
            except Exception:
                log.warning("Could not read Activity preferences; recording events as visible", exc_info=True)
                ignored = set()
        if not _has_actor(ev) and ev.get("source") == "audit-log":
            ev = {**ev, "actor_note": "OCI Audit recorded this event without a caller identity."}
        elif not _has_actor(ev):
            who = lookup_actor(svc, ev) if lookups < MAX_ACTOR_LOOKUPS else None
            lookups += 1
            if who:
                ev = {**ev, "actor": who, "source": "events-service + audit-log lookup"}
            else:
                ev = {**ev, "actor_note": "OCI Events did not include a caller identity. Check the Audit log for this operation."}
        key, rec = activity_record(ev, *hit, paths=paths, ignored=ignored)
        if getattr(svc,"store",None):
            from .high_risk_items import capture
            capture(svc.store, ev, rec)
            from .alert_hub import privileged_audit
            privileged_audit(svc.store,ev,rec)
        if rec["operation"] in POLICY_OPS and getattr(svc,"store",None):
            from .privileged_access import policy_change
            policy_change(svc.store,ev,rec)
        body = json.dumps(rec, default=str, separators=(",", ":"))
        if getattr(svc, "v3", None) is not None:
            from .v3_sink import guarded
            guarded({}, "activity", svc.v3.activity, _tree(svc.ctx), rec)
        if getattr(svc, "archive", None):
            svc.archive.record("activity", rec["event_time"], rec)
        if svc.history_store.put_new(key, body):
            written += 1
        elif ev.get("source") == "audit-log" and ev.get("event_id"):
            previous = svc.history_store.get_json(key)
            if previous and previous.get("source") != "audit-log":
                # Both services can deliver the same ID. Keep the immutable original and append the Audit copy.
                written += svc.history_store.put_new(key.removesuffix(".json") + ".audit.json", body)
    return written


# --------------------------------------------------------------------------- caches (per warm container)
_TREE: dict = {"t": 0.0, "tree": None}
_RULES: dict = {"raw": None, "rs": None}
TREE_TTL = 600.0


def _tree(ctx, force: bool = False) -> CompartmentTree:
    if force or _TREE["tree"] is None or time.time() - _TREE["t"] > TREE_TTL:
        _TREE.update(tree=CompartmentTree.load(ctx), t=time.time())
    return _TREE["tree"]


def _ruleset(svc) -> RuleSet:
    raw = svc.config_store.get(svc.config_object)
    if raw is None:
        raise ConfigError([f"rules object {svc.config_object!r} not found in the config bucket"])
    if raw != _RULES["raw"]:
        plugins.load_all()
        bad = custom.sync_custom(json.loads(raw))
        if bad:
            raise ConfigError(bad)
        _RULES.update(raw=raw, rs=RuleSet.from_json(raw, known_types=set(REGISTRY), known_plugins=all_plugins()))
    return _RULES["rs"]


def _compartment_paths(svc, events: list[dict]) -> dict:
    """Compartment names for the events that will be recorded: from the cache object, and only when an OCID is
    new to it one list call (which also refreshes the cache). Never fails the batch."""
    ids = {e.get("compartment_id") for e in events if activity_category(e)} - {None}
    if not ids or getattr(svc, "store", None) is None:
        return {}
    try:
        ctx = svc.ctx
        loader = (lambda: _tree(ctx, force=True)) if ctx is not None else None
        return CompartmentNames(svc.store, loader).resolve(ids)
    except Exception:  # noqa: BLE001
        log.warning("could not resolve compartment names", exc_info=True)
        return {}


def audit_finding_run(region, resource_id, events):
    identities = sorted({(e.get("event_id") or e.get("request_id") or "", e.get("event_time") or "") for e in events})
    when = max((ts for _, at in identities if (ts := parse_ts(at))), default=None)
    if not when or any(not eid for eid, _ in identities):
        return new_event_run_id()
    digest = hashlib.sha256(json.dumps([region, resource_id, identities]).encode()).hexdigest()[:20]
    return when.strftime("%Y%m%dT%H%M%SZ") + "-evt-" + digest


def new_event_run_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-evt-" + secrets.token_hex(2)


def _transient(e: Exception) -> bool:
    """Worth retrying (Connector Hub redelivers the batch when the function fails)."""
    if isinstance(e, oci.exceptions.ServiceError):
        if e.target_service == "nosql" and e.status == 404 and e.code == "NotAuthorizedOrNotFound":
            return True  # Preserve the batch if intermittent NoSQL authorization outlasts client retries.
        return e.status in (-1, 408, 409, 429, 500, 502, 503, 504)
    return isinstance(e, (oci.exceptions.RequestException, oci.exceptions.ConnectTimeout,
                          TimeoutError, ConnectionError))


# --------------------------------------------------------------------------- the handler
def audit_alerts(svc, ruleset, events: list[dict]) -> int:
    """Alerts for watches that name Audit log event types (for example IAM policy create/update/delete/get).
    A marker record per (event, alert) is written first, so a redelivered batch never alerts twice."""
    watches = [w for w in ruleset.tracking.watches if w.enabled and w.audit_events]
    if not watches or svc.history_store is None:
        return 0
    floor = SEV_RANK[ruleset.min_severity]
    sent = 0
    for w in watches:
        wanted = {t.lower() for t in w.audit_events}
        topic = ruleset.topic_by_name(w.notify_topic, svc.default_topic_id)
        for ev in events:
            domain_type = ("com.oraclecloud.identitycontrolplane." + ev["event_name"].lower()
                           if ev.get("domain_success") else None)
            if ((ev["event_type"].lower() not in wanted and domain_type not in wanted)
                    or not (ev.get("domain_success") or _succeeded(ev["status"]))
                    or (w.audit_event_name and ev.get("event_name") != w.audit_event_name)):
                continue
            eid = ev.get("event_id") or hashlib.sha1(f"{ev.get('request_id')}|{ev['event_type']}|{ev.get('event_time')}".encode()).hexdigest()[:24]
            marker = f"audit-alerts/dt={(ev.get('event_time') or '')[:10] or 'unknown'}/{re.sub(r'[^A-Za-z0-9._-]', '_', str(eid))}__{w.id}.json"
            who = ev.get("actor") or {}
            rec = {"schema_version": 1, "kind": "audit_alert", "alert_id": w.id, "alert_name": w.name, "severity": w.severity,
                   "event_type": ev["event_type"], "event_time": ev.get("event_time"), "event_id": eid,
                   "region": ev.get("region"),
                   "actor": who, "resource": {"id": ocid_of(ev) or ev.get("resource_id"), "name": ev.get("resource_name"),
                                              "compartment_id": ev.get("compartment_id")}, "request_id": ev.get("request_id")}
            if not svc.history_store.put_new(marker, json.dumps(rec, default=str, separators=(",", ":"))):
                continue                    # already handled
            emailed = SEV_RANK[w.severity] >= floor and topic is not None
            status.mark_alert(svc, w.id, w.severity, "audit-log", ocid_of(ev) or ev.get("resource_id") or "", emailed,
                              ev["event_type"].split(".")[-1])
            if not emailed:
                continue
            body = "\n".join([f"{w.name}", f"Event: {ev['event_type']}", f"When: {ev.get('event_time')}",
                              f"Region: {ev.get('region') or 'unknown'}",
                              f"By: {who.get('principal_name') or who.get('principal_id') or 'unknown'}"
                              + (f" from {who.get('ip_address')}" if who.get("ip_address") else ""),
                              f"Resource: {ev.get('resource_name') or ''} {ocid_of(ev) or ev.get('resource_id') or ''}".rstrip(),
                              f"Request: {ev.get('request_id') or ''}"])
            from .findings import portal_link
            if link := portal_link("watch", marker):
                body += f"\nOpen Audit alert: {link}"
            svc.notifier.publish(topic, f"[{w.severity}] OCI Config Guard {w.id}: {w.name}", body)
            sent += 1
    return sent


def run_event_handler(svc, payload) -> dict:
    """Handle one batch of Audit entries, and leave a small status record of what happened (Admin > Events)."""
    try:
        out = _run_event_handler(svc, payload)
    except Exception as e:  # noqa: BLE001
        status.mark_event_batch(svc, {}, f"{type(e).__name__}: {str(e)[:250]}")
        raise
    status.mark_event_batch(svc, out)
    return out


def _run_event_handler(svc, payload) -> dict:
    t0 = time.time()
    deadline = t0 + svc.time_budget
    entries = entries_of(payload)
    events = [e for e in (parse_entry(r) for r in entries) if e]
    if os.environ.get("AUDIT_ONLY", "").lower() == "true":
        from .audit_detections import release_event
        events = [e for e in events if e["source"] == "audit-log" or release_event(e)]
    region = payload.get("audit_region") if isinstance(payload, dict) else None
    if region is not None and (not isinstance(region, str) or not re.fullmatch(r"[a-z][a-z0-9-]+-[0-9]+", region)):
        raise ValueError("Invalid Audit relay region")
    region = region or getattr(svc.ctx, "default_region", None)
    for event in events:
        event["region"] = region
    from .privileged_access import profile_update, record_secret_rotation
    parsed_count = len(events)
    detection_events = events
    events = [e for e in events if not record_secret_rotation(svc.store, e)]
    hits = [h for e in events for h in classify(e)]
    log.debug("batch: %d entries, %d matched a captured type", len(events), len(hits))
    for h in hits:
        log.debug("entry %s -> %s %s", h.event.get("event_type"), h.spec.rtype, h.rid)
    summary: dict = {"received": len(entries), "parsed": parsed_count,
                     "relevant": len({id(h.event) for h in hits}), "types": {}, "errors": [], "region": region}
    try:
        from .audit_detections import record_batch
        summary["new_audit_detections"] = record_batch(svc.store, detection_events)
    except Exception as exc:
        log.exception("Audit anomaly detection failed")
        if _transient(exc):
            raise
        summary["errors"].append(f"audit detections: {type(exc).__name__}: {str(exc)[:300]}")
    try:
        summary["activity_recorded"] = record_activity(svc, events, _compartment_paths(svc, events))
    except Exception as e:  # noqa: BLE001
        log.exception("activity ledger write failed")
        if _transient(e):
            raise                      # Connector Hub redelivers; the writes are idempotent
        summary["errors"].append(f"activity: {type(e).__name__}: {str(e)[:300]}")
    try:
        profile_update(events, svc.store)
    except Exception as e:  # noqa: BLE001
        log.exception("privileged profile Audit update failed")
        if _transient(e):
            raise
        summary["errors"].append(f"privileged profiles: {type(e).__name__}: {str(e)[:300]}")
    try:
        rs_early = _ruleset(svc)
        if rs_early.tracking.enabled:
            summary["audit_alerts"] = audit_alerts(svc, rs_early, events)
    except ConfigError:
        pass
    except Exception as e:  # noqa: BLE001
        log.exception("audit alerts failed")
        if _transient(e):
            raise
        summary["errors"].append(f"audit alerts: {type(e).__name__}: {str(e)[:300]}")
    recheck_failure = None
    try:
        if getattr(svc, "v3", None) is not None:
            from .audit_recheck import recheck
            ids = {}
            triggers = defaultdict(list)
            for event in events:
                if (event["source"] != "audit-log" or event["action"] not in MUTATING
                        or not str(event["status"]).startswith("2")):
                    continue
                rid = event.get("resource_id") or ""
                if rid.startswith("ocid1."):
                    ids[rid] = event.get("compartment_id")
                    triggers[rid].append(event)
                elif _op_of(event)[0] == "objectstorage" and find_bucket_name(event):
                    tree = _tree(svc.ctx)
                    bucket = REGISTRY["object_storage_bucket"](svc.ctx, region, tree, prune=False)
                    doc = bucket.get_one(find_bucket_name(event))
                    if doc:
                        ids[doc["id"]] = doc["compartment_id"]
                        triggers[doc["id"]].append(event)
            if ids:
                tree, ruleset = _tree(svc.ctx), _ruleset(svc)
                inventory = {}
                summary["findings_rechecked"] = sum(recheck(svc, ruleset, tree, rid, region, audit_finding_run(region, rid, triggers[rid]), deadline,
                                                           inventory, ids[rid]) for rid in sorted(ids))
    except Exception as exc:
        log.exception("Audit finding recheck failed")
        summary["errors"].append(f"finding recheck: {type(exc).__name__}: {str(exc)[:200]}")
        recheck_failure = exc
    if not hits:
        if recheck_failure:
            raise recheck_failure
        log.info("event batch: %s", {k: v for k, v in summary.items() if k != "errors"})
        return summary

    try:
        ruleset = _ruleset(svc)
    except ConfigError as e:
        if recheck_failure:
            raise recheck_failure
        summary["errors"] = e.errors[:10]
        log.error("event handler: rules not usable: %s", e.errors[:3])
        return summary
    if not ruleset.tracking.enabled or svc.history_store is None:
        if recheck_failure:
            raise recheck_failure
        summary["skipped"] = "change tracking is disabled or no history bucket is configured"
        return summary

    ctx = svc.ctx
    tree = _tree(ctx)
    unknown = {h.event.get("compartment_id") for h in hits} - {None} - set(tree.by_id)
    if unknown:
        tree = _tree(ctx, force=True)       # a compartment created since the cache was filled
    run_id = new_event_run_id()
    by_type: dict[str, list[Hit]] = defaultdict(list)
    for h in hits:
        by_type[h.spec.rtype].append(h)

    transient: Exception | None = recheck_failure
    for rtype, items in sorted(by_type.items()):
        try:
            summary["types"][rtype] = _process_type(svc, ruleset, tree, run_id, rtype, items, deadline)
        except Exception as e:  # noqa: BLE001
            log.exception("event handling failed for %s", rtype)
            summary["errors"].append(f"{rtype}: {type(e).__name__}: {str(e)[:300]}")
            if _transient(e):
                transient = transient or e
    summary["duration_seconds"] = round(time.time() - t0, 1)
    summary["run_id"] = run_id
    log.info("event batch done: %s", {k: v for k, v in summary.items() if k != "errors"})
    try:
        day = run_id[:4] + "-" + run_id[4:6] + "-" + run_id[6:8]
        svc.store.put_json(f"event-runs/dt={day}/{run_id}.json", summary)
    except Exception:  # noqa: BLE001 - diagnostics only
        log.exception("could not write the event run summary")
    if transient is not None:
        raise transient     # Connector Hub redelivers the batch; records are idempotent
    if summary["errors"]:
        _alert_admin(svc, summary)
    return summary


def _alert_admin(svc, summary: dict) -> None:
    if not svc.default_topic_id:
        return
    try:
        svc.notifier.publish(svc.default_topic_id, "OCI Config Guard: real-time event handling failed",
                             "These events could not be processed (the next scan will still pick the changes up):\n"
                             + "\n".join(summary["errors"])[:20000])
    except Exception:  # noqa: BLE001
        log.exception("could not publish the event handler alert")


def _process_type(svc, ruleset, tree, run_id: str, rtype: str, items: list[Hit], deadline: float) -> dict:
    ctx = svc.ctx
    cls = REGISTRY[rtype]
    region = ctx.home_region if cls.global_service else (items[0].event.get("region") or ctx.default_region)
    if not ruleset.tracking_enabled_for(rtype, region):
        return {"skipped": "type not tracked in this region"}
    tracked = ruleset.tracking_compartments(rtype, region, tree)
    collector = cls(ctx, region, tree, prune=False)
    recorder = ChangeRecorder(svc, ruleset, tree, run_id, region, rtype, deadline)
    tenancy = ctx.tenancy_id

    # ---- what to look at -------------------------------------------------------------------
    # Events whose resource is not the user/group itself (membership changes) can explain any change.
    broad = [h.event for h in items if h.spec.kind in (("membership", "refresh") if rtype == "iam_group"
                                                         else ("membership",))]
    keyed: list[dict] = []                 # events attributable to one resource
    resources: list[dict] = []
    only: set[str] | None
    comps: set[str]
    members_scan = False

    if rtype == "iam_group":
        comps, only = {tenancy}, None      # full listing: groups are few and membership needs it anyway
        for h in items:
            if h.rid:
                keyed.append({**h.event, "resource_id": h.rid})
    else:
        rids = sorted({h.rid for h in items if h.rid})
        only = set(rids)
        comps = set()
        for h in items:
            if h.rid:
                keyed.append({**h.event, "resource_id": h.rid})
        hint = {h.rid: h.event.get("compartment_id") for h in items if h.rid}
        fetched = collector.pmap(lambda r: (r, collector.get_one(r)), rids) if rids else []
        for rid, doc in fetched:
            if doc is not None:
                resources.append(doc)
                only.add(doc["id"])         # a bucket is asked for by name but recorded under its OCID
                comps.add(doc["compartment_id"])
            elif hint.get(rid):
                comps.add(hint[rid])
        idmap = {rid: doc["id"] for rid, doc in fetched if doc is not None}
        keyed = [{**e, "resource_id": idmap.get(e["resource_id"], e["resource_id"])} for e in keyed]
        if rtype == "iam_user":
            comps.add(tenancy)
            members_scan = bool(broad)
    comps = {c for c in comps if c in tracked}
    if not comps:
        return {"skipped": "outside the tracked compartments"}

    prior = recorder.load_states(sorted(comps))
    if recorder.started is None:
        return {"skipped": "no baseline yet (the first scan records it)"}

    if rtype == "iam_group":
        docs, errors = collector.collect([tenancy], deadline=deadline)
        if errors:
            raise RuntimeError(f"group listing failed: {errors[0]['error']}")
        resources = docs
    elif members_scan:
        resources, only = _patch_memberships(svc, collector, tenancy, prior, resources, only)

    with_actor = [e for e in keyed if (e.get("actor") or {}).get("principal_name")]
    broad_actor = [e for e in broad if (e.get("actor") or {}).get("principal_name")]
    # Events-service messages carry no principal. With nothing to attribute from, pass None so the recorder looks
    # the actor up in the Audit log (retrying pending entries) instead of recording "unknown".
    events = EventIndex(with_actor, broad=broad_actor) if (with_actor or broad_actor) else None
    res_in_scope = [r for r in resources if r["compartment_id"] in tracked]
    stats = recorder.process(res_in_scope, sorted(comps), set(), prior, only=only, events=events, event_driven=True)
    stats["events"] = len(items)
    return stats


def _patch_memberships(svc, collector, tenancy: str, prior: dict, resources: list[dict],
                       only: set[str]) -> tuple[list[dict], set[str]]:
    """A membership change alters users' group_names. Recompute that for every recorded user from one
    set of group listings instead of re-reading each user (which costs ~5 calls per user)."""
    group_cls = REGISTRY["iam_group"](svc.ctx, collector.region, collector.tree, prune=False)
    groups, members, _ = group_cls.memberships()
    names_of: dict[str, list[str]] = defaultdict(list)
    gname = {g.id: g.name for g in groups}
    for gid, uids in members.items():
        for uid in uids:
            names_of[uid].append(gname[gid])
    fresh = {r["id"] for r in resources}
    patched = list(resources)
    st = prior.get(tenancy) or {}
    for uid, rec in (st.get("items") or {}).items():
        if uid in fresh:
            continue
        item = deepcopy(rec["item"])
        names = sorted(names_of.get(uid, []))
        item["group_names"] = names
        item["is_tenancy_admin"] = "Administrators" in names
        patched.append(item)
    return patched, set(only) | {r["id"] for r in patched}
