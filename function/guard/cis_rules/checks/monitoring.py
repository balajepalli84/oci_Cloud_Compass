"""CIS section 4: Logging and Monitoring. Logic follows Oracle's CIS reports script (cis_reports.py).

4.3-4.12, 4.15 and 4.18 need an ACTIVE Events rule in the root compartment whose eventType list contains every
required event type, with an action that notifies someone: any non-Notifications action, or a Notifications
topic that has at least one ACTIVE subscription. 4.3-4.5, 4.7-4.12 and 4.18 are checked in every region; 4.6
(IAM policies exist only in the home region) in the home region; 4.15 in the Cloud Guard reporting region.
"""
from __future__ import annotations

from .. import sources
from .registry import Violation, resource, scan

PRINCIPAL_TAG = "${iam.principal.name}"   # 4.1
FLOW_LOG_SERVICE = "flowlogs"             # 4.13
REQUIRED_DETECTORS = {"IAAS_CONFIGURATION_DETECTOR", "IAAS_ACTIVITY_DETECTOR"}   # 4.14
KEY_ROTATION_DAYS = 365                   # 4.16
WRITE_CATEGORY = "write"                  # 4.17

_IDCP = "com.oraclecloud.identitycontrolplane."
_VN = "com.oraclecloud.virtualnetwork."
EVENT_TYPES: dict[str, list[str]] = {
    "4.3": [_IDCP + e for e in ("createidentityprovider", "deleteidentityprovider", "updateidentityprovider")],
    "4.4": [_IDCP + e for e in ("addidpgroupmapping", "removeidpgroupmapping", "updateidpgroupmapping")],
    "4.5": [_IDCP + e for e in ("creategroup", "deletegroup", "updategroup")],
    "4.6": [_IDCP + e for e in ("createpolicy", "deletepolicy", "updatepolicy")],
    "4.7": [_IDCP + e for e in ("createuser", "deleteuser", "updateuser", "updateusercapabilities", "updateuserstate")],
    "4.8": [_VN + e for e in ("createvcn", "deletevcn", "updatevcn")],
    "4.9": [_VN + e for e in ("changeroutetablecompartment", "createroutetable", "deleteroutetable", "updateroutetable")],
    "4.10": [_VN + e for e in ("changesecuritylistcompartment", "createsecuritylist", "deletesecuritylist",
                               "updatesecuritylist")],
    "4.11": [_VN + e for e in ("changenetworksecuritygroupcompartment", "createnetworksecuritygroup",
                               "deletenetworksecuritygroup", "updatenetworksecuritygroup")],
    "4.12": [_VN + e for e in (
        "createdrg", "deletedrg", "updatedrg", "createdrgattachment", "deletedrgattachment", "updatedrgattachment",
        "changeinternetgatewaycompartment", "createinternetgateway", "deleteinternetgateway", "updateinternetgateway",
        "changelocalpeeringgatewaycompartment", "createlocalpeeringgateway", "deletelocalpeeringgateway.end",
        "updatelocalpeeringgateway")]
    + ["com.oraclecloud.natgateway." + e for e in (
        "changenatgatewaycompartment", "createnatgateway", "deletenatgateway", "updatenatgateway")]
    + ["com.oraclecloud.servicegateway." + e for e in (
        "attachserviceid", "changeservicegatewaycompartment", "createservicegateway", "deleteservicegateway.end",
        "detachserviceid", "updateservicegateway")],
    "4.15": ["com.oraclecloud.cloudguard." + e for e in ("problemdetected", "problemdismissed", "problemremediated")],
    "4.18": ["com.oraclecloud.identitysignon.interactivelogin"],
}
WHAT = {"4.3": "identity provider changes", "4.4": "IdP group mapping changes", "4.5": "IAM group changes",
        "4.6": "IAM policy changes", "4.7": "user changes", "4.8": "VCN changes", "4.9": "route table changes",
        "4.10": "security list changes", "4.11": "network security group changes", "4.12": "network gateway changes",
        "4.15": "Cloud Guard problems", "4.18": "local user authentication"}


# ---------------------------------------------------------------- 4.1, 4.2
@scan("4.1")
def check_4_1(ctx):
    """A root-compartment tag default records who created each resource (${iam.principal.name})."""
    if PRINCIPAL_TAG not in sources.tag_default_values(ctx):
        return Violation(f"No tag default in the root compartment uses {PRINCIPAL_TAG}",
                         resource_id=ctx.tenancy_id, resource_name="root compartment", compartment_id=ctx.tenancy_id)


@scan("4.2")
def check_4_2(ctx):
    """At least one Notifications topic has an active subscription, in any subscribed region."""
    regions = sorted(ctx.subscribed_regions(), key=lambda r: r != ctx.home_region)
    for region in regions:
        if sources.has_active_subscription(ctx, region):
            return None
    return Violation("No Notifications topic has an active subscription in any region", resource_id=ctx.tenancy_id,
                     resource_name="root compartment", compartment_id=ctx.tenancy_id)


# ---------------------------------------------------------------- 4.3-4.12, 4.15, 4.18
def notifies(rule: dict, active_topics: set[str]) -> bool:
    for action in rule["actions"]:
        if action["type"] != "ONS":
            return True
        if action["topic_id"] in active_topics:
            return True
    return False


def missing_event_rule(ctx, control: str, region: str) -> Violation | None:
    required = set(EVENT_TYPES[control])
    active_topics = {s["topic_id"] for s in sources.subscriptions(ctx, region) if s["lifecycle_state"] == "ACTIVE"}
    for rule in sources.root_event_rules(ctx, region):
        if required <= rule["event_types"] and notifies(rule, active_topics):
            return None
    return Violation(f"No root-compartment event rule in {region} notifies on {WHAT[control]}",
                     resource_id=ctx.tenancy_id, resource_name="root compartment", compartment_id=ctx.tenancy_id,
                     check=region, details={"region": region, "required_event_types": sorted(required)})


def _event_check(control: str, where: str):
    """where: 'regional' (every region), 'home' (home region) or 'cloud_guard' (Cloud Guard reporting region)."""
    def fn(ctx):
        if where == "home":
            return missing_event_rule(ctx, control, ctx.home_region)
        if where == "cloud_guard" and ctx.region != sources.cloud_guard_reporting_region(ctx):
            return None
        return missing_event_rule(ctx, control, ctx.region)
    fn.__name__ = f"check_{control.replace('.', '_')}"
    fn.__doc__ = f"A notification is sent on {WHAT[control]}."
    return scan(control, scope="tenancy" if where == "home" else "regional")(fn)


for _control in EVENT_TYPES:
    _event_check(_control, {"4.6": "home", "4.15": "cloud_guard"}.get(_control, "regional"))


# ---------------------------------------------------------------- 4.13
@resource("4.13", "subnet")
def check_4_13(subnet, ctx):
    """VCN flow logging is enabled for every subnet (a flow log on the subnet or on its VCN).
    Limitation: capture-filter rules are reported, not evaluated."""
    region = subnet.get("region") or ctx.region
    logs = [log for log in sources.service_logs(ctx, region) if log["service"] == FLOW_LOG_SERVICE
            and log["resource"] in (subnet["id"], subnet.get("vcn_id"))]
    if not logs:
        return Violation(f"Subnet {subnet['name']} has no VCN flow log")


# ---------------------------------------------------------------- 4.14
@resource("4.14", "cloud_guard")
def check_4_14(cg, ctx):
    """Cloud Guard is enabled on the root compartment with configuration and activity detectors and a responder."""
    problems = []
    if cg.get("status") != "ENABLED":
        problems.append("Cloud Guard is not enabled")
    elif not cg.get("root_target_id"):
        problems.append("no Cloud Guard target covers the root compartment")
    else:
        missing = REQUIRED_DETECTORS - set(cg.get("root_detectors") or [])
        if missing:
            problems.append("the root target lacks " + ", ".join(sorted(missing)))
        if not cg.get("root_has_responder_recipe"):
            problems.append("the root target has no responder recipe")
    if problems:
        return Violation("; ".join(problems).capitalize(), details={"status": cg.get("status")})


# ---------------------------------------------------------------- 4.16
@resource("4.16", "kms_key")
def check_4_16(key, ctx):
    """Customer-managed keys are rotated at least annually."""
    age = key.get("current_key_version_age_days")
    if key.get("is_primary") is not False and age is not None and age >= KEY_ROTATION_DAYS:
        return Violation(f"Key {key['name']} was last rotated {age} days ago (limit {KEY_ROTATION_DAYS})",
                         details={"current_key_version_age_days": age})


# ---------------------------------------------------------------- 4.17
@resource("4.17", "object_storage_bucket")
def check_4_17(bucket, ctx):
    """Write-level Object Storage logging is enabled for every bucket."""
    region = bucket.get("region") or ctx.region
    if not any(log["service"] == "objectstorage" and log["category"] == WRITE_CATEGORY and log["resource"] == bucket["name"]
               for log in sources.service_logs(ctx, region)):
        return Violation(f"Bucket {bucket['name']} has no write-access log")
