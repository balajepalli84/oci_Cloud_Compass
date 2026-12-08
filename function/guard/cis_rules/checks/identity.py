"""CIS section 1: Identity and Access Management. Logic follows Oracle's CIS reports script (cis_reports.py)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .. import sources
from .registry import Violation, resource, scan

KEY_MAX_DAYS = 90            # 1.8-1.11
UNUSED_MAX_DAYS = 45         # 1.16
MIN_PASSWORD_LENGTH = 14     # 1.4
MAX_PASSWORD_AGE_DAYS = 365  # 1.5
MIN_PASSWORD_HISTORY = 24    # 1.6
ADMIN_POLICIES = {"tenant admin policy", "psm-root-policy"}
ADMIN_GROUP_GUARD = "TARGET.GROUP.NAME!=ADMINISTRATORS"
INSTANCE_PRINCIPAL_HINTS = ("FNFUNC", "INSTANCE", "AUTONOMOUSDATABASE", "RESOURCE.COMPARTMENT.ID")
# 1.15: a "manage" grant on a storage resource must exclude every delete permission (or be the storage admin
# grant that allows only those deletes).
STORAGE_DELETES = {
    "all-resources": ["BUCKET_DELETE", "OBJECT_DELETE", "EXPORT_SET_DELETE", "MOUNT_TARGET_DELETE",
                      "FILE_SYSTEM_DELETE", "VOLUME_BACKUP_DELETE", "VOLUME_DELETE", "FILE_SYSTEM_DELETE_SNAPSHOT"],
    "file-family": ["EXPORT_SET_DELETE", "MOUNT_TARGET_DELETE", "FILE_SYSTEM_DELETE", "FILE_SYSTEM_DELETE_SNAPSHOT"],
    "file-systems": ["FILE_SYSTEM_DELETE", "FILE_SYSTEM_DELETE_SNAPSHOT"],
    "mount-targets": ["MOUNT_TARGET_DELETE"],
    "object-family": ["BUCKET_DELETE", "OBJECT_DELETE"],
    "buckets": ["BUCKET_DELETE"],
    "objects": ["OBJECT_DELETE"],
    "volume-family": ["VOLUME_BACKUP_DELETE", "VOLUME_DELETE", "BOOT_VOLUME_BACKUP_DELETE"],
    "volumes": ["VOLUME_DELETE"],
    "volume-backups": ["VOLUME_BACKUP_DELETE"],
    "boot-volume-backups": ["BOOT_VOLUME_BACKUP_DELETE"],
}


# ---------------------------------------------------------------- policies (1.1, 1.2, 1.3, 1.15)
def _where(statement: str) -> str | None:
    parts = statement.split("where")
    return parts[1].upper().replace(" ", "").replace("'", "") if len(parts) == 2 else None


def _grants(policy, *needles, exempt=("tenant admin policy",)):
    if (policy.get("name") or "").lower() in exempt:
        return []
    return [s for s in policy.get("statements") or []
            if "ALLOW GROUP" in s.upper() and all(n in s.upper() for n in needles)]


@resource("1.1", "iam_policy")
def check_1_1(policy, ctx):
    """Service-level admins: no group may manage all-resources (outside the Tenant Admin Policy)."""
    found = _grants(policy, "TO MANAGE ALL-RESOURCES")
    if found:
        return Violation(f"Policy {policy['name']} lets a group manage all resources", details={"statements": found})


@resource("1.2", "iam_policy")
def check_1_2(policy, ctx):
    """Only the Administrators group may manage all resources in the tenancy."""
    found = _grants(policy, "TO MANAGE ALL-RESOURCES IN TENANCY")
    if found:
        return Violation(f"Policy {policy['name']} grants manage all-resources in tenancy", details={"statements": found})


def _touches_admin_group(statement: str) -> bool:
    s = statement.upper()
    return ("TENANCY" in s and ("TO MANAGE " in s or "TO USE" in s)
            and ("ALL-RESOURCES" in s or (" GROUPS " in s and " USERS " in s)))


@resource("1.3", "iam_policy")
def check_1_3(policy, ctx):
    """IAM administrators cannot update the tenancy Administrators group."""
    found = [s for s in _grants(policy, exempt=ADMIN_POLICIES)
             if _touches_admin_group(s) and ADMIN_GROUP_GUARD not in (_where(s) or "")]
    if found:
        return Violation(f"Policy {policy['name']} can change the Administrators group",
                         details={"statements": found, "required_condition": "target.group.name != 'Administrators'"})


def _storage_violation(statement: str) -> bool:
    where = _where(statement)
    if where is None:
        return True
    for family, deletes in STORAGE_DELETES.items():
        if family.upper() not in statement.upper():
            continue
        denies = all(f"REQUEST.PERMISSION!={d}" in where for d in deletes)
        storage_admin = all(f"REQUEST.PERMISSION={d}" in where for d in deletes)
        if denies == storage_admin:          # neither (or, oddly, both): not a recognised safe grant
            return True
    return False


@resource("1.15", "iam_policy")
def check_1_15(policy, ctx):
    """Storage service-level admins cannot delete the resources they manage."""
    found = [s for s in _grants(policy, "TO MANAGE ", exempt=ADMIN_POLICIES)
             if any(family.upper() in s.upper() for family in STORAGE_DELETES) and _storage_violation(s)]
    if found:
        return Violation(f"Policy {policy['name']} lets a storage admin delete storage resources",
                         details={"statements": found})


# ---------------------------------------------------------------- password policy (1.4, 1.5, 1.6)
def _domain_finding(domain, field, ok, requirement):
    value = domain.get(field)
    if domain.get("password_policy_error"):
        return Violation(f"Password policy of domain {domain['name']} could not be read: {domain['password_policy_error']}")
    if not value or not ok(value):
        return Violation(f"Domain {domain['name']}: {requirement} (currently {value or 'not set'})",
                         details={field: value})


@resource("1.4", "identity_domain")
def check_1_4(domain, ctx):
    """Password policy requires at least 14 characters."""
    return _domain_finding(domain, "password_min_length", lambda v: v >= MIN_PASSWORD_LENGTH,
                           f"minimum password length must be {MIN_PASSWORD_LENGTH} or more")


@resource("1.5", "identity_domain")
def check_1_5(domain, ctx):
    """Passwords expire within 365 days."""
    return _domain_finding(domain, "password_expires_after_days", lambda v: v <= MAX_PASSWORD_AGE_DAYS,
                           f"passwords must expire within {MAX_PASSWORD_AGE_DAYS} days")


@resource("1.6", "identity_domain")
def check_1_6(domain, ctx):
    """Password policy prevents reuse of the last 24 passwords."""
    return _domain_finding(domain, "password_history_count", lambda v: v >= MIN_PASSWORD_HISTORY,
                           f"the last {MIN_PASSWORD_HISTORY} passwords must not be reused")


# ---------------------------------------------------------------- users (1.7-1.13, 1.16, 1.17)
def _active(user) -> bool:
    return user.get("lifecycle_state") == "ACTIVE"


def _local_console_user(user) -> bool:
    return _active(user) and not user.get("is_federated") and bool(user.get("can_use_console_password"))


@resource("1.7", "iam_user")
def check_1_7(user, ctx):
    """MFA is enabled for every local user with a console password."""
    if _local_console_user(user) and not user.get("is_mfa_activated"):
        return Violation(f"User {user['name']} can sign in to the Console without MFA")


def _old(user, field, what):
    age = user.get(field)
    if age is not None and age >= KEY_MAX_DAYS:
        return Violation(f"User {user['name']} has {what} {age} days old (limit {KEY_MAX_DAYS})", details={field: age})


@resource("1.8", "iam_user")
def check_1_8(user, ctx):
    """API keys rotate within 90 days."""
    return _old(user, "oldest_api_key_age_days", "an API key")


@resource("1.9", "iam_user")
def check_1_9(user, ctx):
    """Customer secret keys rotate within 90 days."""
    return _old(user, "oldest_customer_secret_key_age_days", "a customer secret key")


@resource("1.10", "iam_user")
def check_1_10(user, ctx):
    """Auth tokens rotate within 90 days."""
    return _old(user, "oldest_auth_token_age_days", "an auth token")


@resource("1.11", "iam_user")
def check_1_11(user, ctx):
    """IAM database passwords rotate within 90 days."""
    return _old(user, "oldest_db_password_age_days", "an IAM database password")


@resource("1.12", "iam_user")
def check_1_12(user, ctx):
    """Tenancy administrators have no API keys."""
    if _active(user) and user.get("is_tenancy_admin") and (user.get("api_key_count") or 0) > 0:
        return Violation(f"Administrator {user['name']} has {user['api_key_count']} API key(s)")


@resource("1.13", "iam_user")
def check_1_13(user, ctx):
    """Every local user has a verified email address."""
    if _active(user) and not user.get("is_federated") and not user.get("external_identifier") \
            and not user.get("email_verified"):
        return Violation(f"User {user['name']} has no verified email address", details={"email": user.get("email")})


@resource("1.16", "iam_user")
def check_1_16(user, ctx):
    """Console credentials unused for 45 days are disabled.
    Limitation: API key last-use is not available from the IAM API used here, so only console sign-in is checked."""
    if not _local_console_user(user):
        return None
    last = user.get("last_successful_login_time")
    cutoff = datetime.now(timezone.utc) - timedelta(days=UNUSED_MAX_DAYS)
    if not last or datetime.fromisoformat(str(last).replace("Z", "+00:00")) < cutoff:
        return Violation(f"User {user['name']} has not signed in for {UNUSED_MAX_DAYS} days but can still",
                         details={"last_successful_login_time": last})


@resource("1.17", "iam_user")
def check_1_17(user, ctx):
    """At most one active API key per user."""
    count = user.get("api_key_count") or 0
    if count >= 2:
        return Violation(f"User {user['name']} has {count} API keys")


# ---------------------------------------------------------------- dynamic groups (1.14)
def uses_instance_principals(matching_rules) -> bool:
    return any(hint in str(rule).upper() for rule in matching_rules for hint in INSTANCE_PRINCIPAL_HINTS)


@scan("1.14")
def check_1_14(ctx):
    """Instance principals (dynamic groups for instances, databases or functions) are used."""
    rules = sources.dynamic_group_rules(ctx)
    if not uses_instance_principals(rules):
        return Violation("No dynamic group matches instances, Autonomous Databases or functions",
                         resource_id=ctx.tenancy_id, resource_name="root compartment", compartment_id=ctx.tenancy_id,
                         details={"dynamic_groups": len(rules)})
