"""Independent, stateless detectors for successful OCI Audit mutations."""
import hashlib
import json
import os
import re

from . import infrastructure_detections as infra
from .alert_hub import publish
from .changes import parse_ts
from .ocid_names import OCID, label

REASONS = {
    "AD-034": "Bucket versioning changed from Enabled to Suspended. Existing versions remain, but subsequent overwrites and deletes can leave less history for recovery.",
    "AD-035": "OCI Audit recorded a successful request to disable this encryption key. Services that depend on the key may lose access to encrypted data. The event alone does not establish an outage.",
    "AD-030": "A successful change in the Compass deployment compartment affected Function code or configuration.",
    "AD-031": "An API Gateway or deployment changed in the Compass compartment. Review its routes and authentication settings.",
    "AD-032": "An object was created, overwritten or deleted in the Compass Function release bucket.",
    "AD-001": "A successful membership change added a user to a group identified as privileged in the Compass inventory.",
    "AD-002": "A successful credential operation affected a user identified as privileged in the Compass inventory. The credential may allow access with that user's permissions.",
    "AD-004": "The policy gained a statement granting management of all resources across the tenancy.",
    "AD-006": "The policy gained an admit or endorse statement that can grant access across tenancy boundaries.",
    "AD-016": "A successful Audit event showed removal or disabling of logging, which can reduce visibility into later activity.",
    "AD-018": "A successful Audit event showed deletion or disabling of a supported Cloud Guard protection.",
    "AD-021": "The bucket was created with public reads enabled or changed from private to publicly readable.",
    "AD-050": "OCI accepted a region subscription request. Verify the region was approved, then plan and apply the Compass stack and confirm its Audit connector is active.",
    "AD-024": "A successful Audit operation scheduled deletion of a key, secret, or vault.",
    "AD-027": "Audit showed a change that exposed a monitored administrative TCP port to an internet-wide source range.",
}


def resource_parts(resource_id):
    parts = (resource_id or "").split("/")
    ids = [part for part in parts if OCID.fullmatch(part)]
    return dict(tenancy_id=next((i for i in ids if i.startswith("ocid1.tenancy.")), None),
                resource_ocid=next((i for i in reversed(ids) if not i.startswith("ocid1.tenancy.")), None),
                credential_fingerprint=next((p for p in parts if re.fullmatch(r"(?:[0-9a-f]{2}:){15}[0-9a-f]{2}", p, re.I)), None))


def privilege_subject(profile, kind, matched):
    fields = ("rule_id", "access", "source_label", "role_id", "policy_id", "policy_name",
              "policy_tenancy_id", "group_ocid")
    grants = []
    for grant in profile.get("grants", [])[:20]:
        evidence = {k: grant[k] for k in fields if grant.get(k)}
        statements = grant.get("policy_statements") or []
        if isinstance(statements, list):
            evidence["policy_statements"] = [s[:1200] for s in statements[:4] if isinstance(s, str)]
        grants.append(evidence)
    return {"kind": kind, "id": profile.get("id") or matched, "name": profile.get("name"),
            "domain": profile.get("domain"), "domain_id": profile.get("domain_id"),
            "inventory_at": profile.get("last_checked"), "grants": grants,
            "grant_count": len(profile.get("grants", []))}


def describe(incident):
    """Read-time compatibility for immutable incidents recorded before richer evidence."""
    item = {**resource_parts(incident.get("resource_id")), **incident}
    item["reason"] = infra.REASONS.get(item["rule"]) or REASONS.get(item["rule"])
    if item["rule"] in infra.CATALOG:
        item["review"] = infra.COMPUTE_REVIEW if item["rule"] in {"AD-039", "AD-040"} else infra.NET_REVIEW
    if item["rule"] == "AD-034":
        item["review"] = ["Confirm the actor and timestamp against an approved storage change.",
                          "Review overwrites and deletes after suspension. If the change was unintended, restore versioning and verify recovery coverage for that interval."]
    elif item["rule"] == "AD-035":
        item["review"] = ["Verify the key's current state in Vault and match the actor to an approved change.",
                          "Identify services configured with this key and check their errors around the event time. Coordinate recovery with the key owner."]
    rid = item.get("resource_ocid") or ""
    if item["rule"] == "AD-002" and not item.get("subject") and rid.startswith("ocid1.user."):
        item["subject"] = {"kind": "User", "id": rid}
    if item["rule"] == "AD-002":
        owner = (item.get("subject") or {}).get("id") or rid
        actor = item.get("actor") or {}
        if item.get("event_name") == "UploadApiKey":
            own = bool(owner and actor.get("principal_id") == owner)
            item["reason"] = ("The user uploaded an API signing key to their own OCI account. " if own else
                              "An API signing key was uploaded to this user's OCI account. ") + (
                "Compass matched the key owner to its Privileged Access inventory. Whoever holds the matching private key can sign OCI API requests as this user, subject to applicable IAM policies.")
            item["review"] = ["Confirm the owner authorized this upload and recognizes the fingerprint and source IP.",
                              "Check subsequent Audit activity for this principal and key. If the upload was unexpected, coordinate removal of the key with the account owner."]
        else:
            item["review"] = ["Verify the credential change with the affected user and review subsequent activity against the grants shown."]
    return item


def public_bucket(op, before, after):
    public = {"ObjectRead", "ObjectReadWithoutList"}
    return after.get("publicAccessType") in public and (
        op == "CreateBucket" or before.get("publicAccessType") == "NoPublicAccess")


def new_statements(before, after):
    old, new = before.get("statements", []), after.get("statements")
    if isinstance(old, list) and isinstance(new, list):
        normalize = lambda s: " ".join(s.lower().split())
        return {normalize(s) for s in new if isinstance(s, str)} - {normalize(s) for s in old if isinstance(s, str)}
    return set()


def policy_grant(op, before, after):
    return (op == "CreatePolicy" or "statements" in before) and any(
        re.search(r"^allow .+ to manage all-resources in tenancy(?:\s|$)", s)
        for s in new_statements(before, after))


def cross_tenancy(op, before, after):
    return (op == "CreatePolicy" or "statements" in before) and any(
        s.startswith(("admit ", "endorse ")) for s in new_statements(before, after))


def logging_removed(op, before, after):
    return op != "UpdateLog" or (before.get("isEnabled") is True and after.get("isEnabled") is False)


def guard_weakened(op, before, after):
    if op.startswith("Delete"):
        return True
    return any(before.get(k) == enabled and after.get(k) == disabled
               for k, enabled, disabled in (("isEnabled", True, False),
                                            ("status", "ENABLED", "DISABLED"),
                                            ("lifecycleState", "ACTIVE", "INACTIVE")))


OBJECT_EVENTS = {"com.oraclecloud.objectstorage." + verb + "object" for verb in ("create", "update", "delete")}


def release_event(event):
    bucket = os.environ.get("COMPASS_RELEASE_BUCKET")
    return bool(bucket and os.environ.get("DATA_COMPARTMENT") and event.get("event_type", "").lower() in OBJECT_EVENTS
                and event.get("compartment_id") == os.environ.get("DATA_COMPARTMENT")
                and (event.get("details") or {}).get("bucketName") == bucket)


RULES = infra.RULES + (
    ("AD-034", "Bucket versioning suspended", "HIGH", "T1490", {"UpdateBucket"},
     lambda op, before, after: before.get("versioning") == "Enabled" and after.get("versioning") == "Suspended"),
    ("AD-035", "Encryption key disabled", "HIGH", None, {"DisableKey"}, None),
    ("AD-030", "Function changed in Compass compartment", "HIGH", "T1525", {"UpdateFunction"}, None),
    ("AD-031", "Gateway changed in Compass compartment", "HIGH", "T1562", {"CreateGateway", "UpdateGateway", "DeleteGateway", "CreateDeployment", "UpdateDeployment", "DeleteDeployment"}, None),
    ("AD-032", "Compass release bucket changed", "HIGH", "T1195", OBJECT_EVENTS, None),
    ("AD-001", "User added to a privileged group", "HIGH", "T1098", {"AddUserToGroup"}, None),
    ("AD-002", "Credential created for a privileged user", "HIGH", "T1098.001", {"UploadApiKey", "CreateAuthToken", "CreateCustomerSecretKey", "CreateOrResetUIPassword"}, None),
    ("AD-004", "Tenancy-wide administrator policy granted", "CRITICAL", "T1098", {"CreatePolicy", "UpdatePolicy"}, policy_grant),
    ("AD-006", "Cross-tenancy trust added", "HIGH", "T1098", {"CreatePolicy", "UpdatePolicy"}, cross_tenancy),
    ("AD-016", "Logging removed or disabled", "HIGH", "T1562.008", {"DeleteLog", "DeleteLogGroup", "UpdateLog"}, logging_removed),
    ("AD-018", "Cloud Guard protection disabled or removed", "HIGH", "T1562.001",
     {"DeleteTarget", "DeleteDetectorRecipe", "DeleteResponderRecipe", "DeleteTargetDetectorRecipe", "DeleteTargetResponderRecipe", "UpdateTargetDetectorRecipeDetectorRule", "UpdateTarget",
      "UpdateDetectorRecipeDetectorRule", "UpdateResponderRecipeResponderRule",
      "UpdateTargetResponderRecipeResponderRule", "UpdateConfiguration"}, guard_weakened),
    ("AD-021", "Bucket made public", "CRITICAL", "T1530", {"CreateBucket", "UpdateBucket"}, public_bucket),
    ("AD-050", "New region subscription accepted", "HIGH", "T1535", {"CreateRegionSubscription"}, None),
    ("AD-024", "Key, secret or vault deletion scheduled", "HIGH", "T1485", {"ScheduleKeyDeletion", "ScheduleKeyVersionDeletion", "ScheduleSecretDeletion", "ScheduleSecretVersionDeletion", "ScheduleVaultDeletion"}, None),
)


def record(store, event, identities):
    release = release_event(event)
    if not release and (event.get("source") != "audit-log" or not (event.get("domain_success") or re.fullmatch(r"2\d\d", str(event.get("status"))))):
        return 0
    eid, stamp, op = (event.get(k) for k in ("event_id", "event_time", "event_name"))
    if release:
        op = event["event_type"].lower()
    if not eid or not parse_ts(stamp):
        return 0
    state = event.get("risk_state") or {}
    if not isinstance(state, dict):
        state = {}
    before, after = (state.get(k) or {} for k in ("previous", "current"))
    if not isinstance(before, dict) or not isinstance(after, dict):
        return 0
    if op in infra.NETWORK or op in infra.LAUNCH:
        return infra.record(store, event, op, before, after)
    count = 0
    for rule, title, severity, technique, operations, condition in RULES:
        if op not in operations or (rule == "AD-018" and "cloudguard" not in (event.get("event_type") or "").lower()):
            continue
        if rule in {"AD-030", "AD-031"}:
            if not os.environ.get("DATA_COMPARTMENT") or os.environ["DATA_COMPARTMENT"] != event.get("compartment_id"):
                continue
            if rule == "AD-031" and "apigateway" not in (event.get("event_type") or "").lower():
                continue
        if rule == "AD-032" and not release:
            continue
        if condition and not condition(op, before, after):
            continue
        subject = None
        parts = resource_parts(event.get("resource_id"))
        if rule == "AD-035" and not (parts.get("resource_ocid") or "").startswith("ocid1.key."):
            continue
        if rule in {"AD-001", "AD-002"}:
            group = rule == "AD-001"
            field, kind = ("groupId", "Group") if group else ("userId", "User")
            details = event.get("details") or {}
            candidates = [after.get(field), details.get(field), parts["resource_ocid"], event.get("resource_id")]
            matched = next((rid for rid in candidates if isinstance(rid, str) and (kind, rid) in identities()), None)
            if not matched:
                continue
            profile = identities()[(kind, matched)]
            subject = privilege_subject(profile, kind, matched)
        key = hashlib.sha256(f"{rule}|{eid}".encode()).hexdigest()
        incident = dict(rule=rule, title=title, severity=severity, technique=technique,
                        **{k: event.get(k) for k in ("event_id", "event_time", "event_name",
                           "resource_id", "resource_name", "compartment_id", "region", "actor",
                           "event_type", "status", "request_id", "action")}, **parts)
        incident["resource_name"] = label(event.get("resource_id"), event.get("resource_name"))
        if release:
            incident["event_name"] = op.rsplit(".", 1)[-1]
            incident["evidence"] = [f"Bucket: {os.environ['COMPASS_RELEASE_BUCKET']}"]
        if subject:
            incident["subject"] = subject
        if rule == "AD-001":
            member = after.get("userId") or (event.get("details") or {}).get("userId")
            if isinstance(member, str) and member.startswith("ocid1.user.") and OCID.fullmatch(member):
                incident["member_id"] = member
        if rule in {"AD-004", "AD-006"}:
            incident["evidence"] = sorted(s for s in new_statements(before, after)
                                          if (policy_grant if rule == "AD-004" else cross_tenancy)(
                                              "CreatePolicy", {}, {"statements":[s]}))
        elif rule == "AD-034":
            incident["evidence"] = ["Versioning before: Enabled", "Versioning after: Suspended"]
        elif rule == "AD-035":
            incident["evidence"] = [f"DisableKey returned HTTP {event['status']}"]
            vault = after.get("vaultId") or before.get("vaultId") or (event.get("details") or {}).get("vaultId")
            if isinstance(vault, str) and vault.startswith("ocid1.vault.") and OCID.fullmatch(vault):
                incident["evidence"].append(f"Vault: {vault}")
        elif rule == "AD-021":
            incident["evidence"] = [f"Public access: {before.get('publicAccessType', 'New bucket')} → {after['publicAccessType']}"]
        elif rule in {"AD-016", "AD-018", "AD-024"}:
            incident["evidence"] = [
                f"{field}: {before[field]} → {after[field]}" for field in ("isEnabled", "status", "lifecycleState")
                if field in before and field in after and before[field] != after[field]
                and all(isinstance(values[field], (bool, str)) for values in (before, after))
            ]
        created = store.put_new(f"audit-detections/{stamp[:10]}/{rule}/{key}.json", json.dumps(incident))
        if rule == "AD-035":
            # Privileged Access publishes under this same Audit event identity.
            publish(store, "privileged-access", eid, "Privileged access warning",
                    f"KMS key disabled · {incident['resource_name'] or incident['resource_id']}", stamp, links=[["detection",f"{stamp[:10]}/{rule}/{key}"]])
        else:
            publish(store, "audit-detections", key, title, f"{severity} · {rule} · {op}", stamp, links=[["detection",f"{stamp[:10]}/{rule}/{key}"]])
        count += int(created)
    return count


def record_batch(store, events):
    from functools import lru_cache
    from .privileged_access import profiles

    @lru_cache(maxsize=1)
    def identities():
        return {(p["kind"], rid): p for p in profiles(store).values()
                for rid in (p["id"], *p.get("aliases", []))}

    return sum(record(store, event, identities) for event in events)
