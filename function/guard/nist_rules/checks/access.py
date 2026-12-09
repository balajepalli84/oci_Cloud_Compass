"""NIST AC (Access Control) checks on users, groups and IAM policies."""
from __future__ import annotations

import oci

from .common import days_since, exempt_policy, is_admin_group, is_trust_statement, parse_statement
from .registry import Violation, resource, scan, setting

IAM_FAMILIES = {"policies", "groups", "users", "dynamic-groups", "identity-providers", "domains"}
SECURITY_FAMILIES = {"vaults", "keys", "secret-family", "log-groups", "logging-family", "serviceconnectors",
                     "cloud-guard-family"}
ESCALATION_FAMILIES = {"policies", "dynamic-groups"}
WORKLOAD_KINDS = {"dynamic-group", "resource"}


# ---------------------------------------------------------------- AC-2 account management
@resource("AC-2.1", "iam_user")
def check_ac_2_1(user, ctx):
    """A local console user has signed in within inactive_days (or is newer than grace_days)."""
    if user.get("is_federated") or user.get("can_use_console_password") is False:
        return None
    inactive, grace = int(setting(ctx, "AC-2.1", "inactive_days")), int(setting(ctx, "AC-2.1", "grace_days"))
    last, age = days_since(user.get("last_successful_login_time")), days_since(user.get("time_created"))
    if last is None and age is not None and age > grace:
        return Violation(f"User {user['name']} has never signed in (created {age} days ago)",
                         details={"created_days_ago": age, "grace_days": grace})
    if last is not None and last > inactive:
        return Violation(f"User {user['name']} has not signed in for {last} days",
                         details={"last_sign_in_days_ago": last, "inactive_days": inactive,
                                  "is_tenancy_admin": bool(user.get("is_tenancy_admin"))},
                         severity="HIGH" if user.get("is_tenancy_admin") else None)


@resource("AC-2.2", "iam_user")
def check_ac_2_2(user, ctx):
    """Every active user belongs to at least one group."""
    if (user.get("lifecycle_state") or "ACTIVE") == "ACTIVE" and not user.get("group_names"):
        return Violation(f"User {user['name']} is not a member of any group",
                         details={"lifecycle_state": user.get("lifecycle_state"), "group_names": user.get("group_names")})


# ---------------------------------------------------------------- AC-6 least privilege
@resource("AC-6.1", "iam_group")
def check_ac_6_1(group, ctx):
    """The Administrators group has no more than max_admins members."""
    limit = int(setting(ctx, "AC-6.1", "max_admins"))
    if group.get("is_admin_group") and (group.get("member_count") or 0) > limit:
        return Violation(f"Administrators has {group['member_count']} members (limit {limit})",
                         details={"members": group.get("member_names"), "max_admins": limit})


def _statements(policy):
    if exempt_policy(policy):
        return
    for text in policy.get("statements") or []:
        parsed = parse_statement(text)
        if parsed:
            yield text, parsed


@resource("AC-6.2", "iam_policy")
def check_ac_6_2(policy, ctx):
    """No use/manage grant to any-user or any-group without a where clause."""
    found = [text for text, s in _statements(policy)
             if any(kind in ("any-user", "any-group") for kind, _ in s["subjects"])
             and (s["verb"] in ("use", "manage") or s["permissions"]) and not s["where"]]
    if found:
        return Violation(f"Policy {policy['name']} grants access to any-user/any-group without a condition",
                         details={"statements": found})


@resource("AC-6.3", "iam_policy")
def check_ac_6_3(policy, ctx):
    """Dynamic groups and resource principals do not get manage all-resources or tenancy-wide IAM management."""
    found = [text for text, s in _statements(policy)
             if any(kind in WORKLOAD_KINDS for kind, _ in s["subjects"]) and s["verb"] == "manage"
             and (s["resource"] == "all-resources" or (s["tenancy"] and s["resource"] in IAM_FAMILIES))]
    if found:
        return Violation(f"Policy {policy['name']} gives a workload identity broad manage rights",
                         details={"statements": found})


@resource("AC-6.4", "iam_policy")
def check_ac_6_4(policy, ctx):
    """Only Administrators may manage policies or dynamic groups across the tenancy."""
    found = [text for text, s in _statements(policy)
             if s["verb"] == "manage" and s["tenancy"] and s["resource"] in ESCALATION_FAMILIES
             and not all(is_admin_group(kind, name) for kind, name in s["subjects"])]
    if found:
        return Violation(f"Policy {policy['name']} lets non-administrators rewrite policies or dynamic groups",
                         details={"statements": found})


@resource("AC-20.1", "iam_policy")
def check_ac_20_1(policy, ctx):
    """Every Endorse/Admit (cross-tenancy) statement is reported for review."""
    found = [text for text in policy.get("statements") or [] if is_trust_statement(text)]
    if found:
        broad = any("all-resources" in text.lower() and "manage" in text.lower() for text in found)
        return Violation(f"Policy {policy['name']} has {len(found)} cross-tenancy statement(s)",
                         details={"statements": found}, severity="HIGH" if broad else None)


# ---------------------------------------------------------------- AC-5 separation of duties
def group_capabilities(statements: list[str]) -> dict[str, dict[str, set]]:
    """{group: {"iam": {families}, "security": {families}}} from manage grants (Administrators skipped)."""
    out: dict[str, dict[str, set]] = {}
    for text in statements:
        s = parse_statement(text)
        if not s or s["verb"] != "manage":
            continue
        area = "iam" if s["resource"] in IAM_FAMILIES else "security" if s["resource"] in SECURITY_FAMILIES else None
        if not area:
            continue
        for kind, name in s["subjects"]:
            if kind == "group" and not is_admin_group(kind, name):
                out.setdefault(name, {"iam": set(), "security": set()})[area].add(s["resource"])
    return out


@scan("AC-5.1", scope="tenancy")
def check_ac_5_1(ctx):
    """No group other than Administrators can manage both IAM and security controls (logs, keys, Cloud Guard)."""
    identity = ctx.client(oci.identity.IdentityClient, region=ctx.home_region)
    statements = []
    for cid in [ctx.tenancy_id, *[c for c in ctx.tree.by_id if c != ctx.tenancy_id]]:
        for policy in ctx.list_all(identity.list_policies, cid):
            if policy.lifecycle_state == "ACTIVE" and not exempt_policy({"name": policy.name}):
                statements += list(policy.statements or [])
    for group, caps in sorted(group_capabilities(statements).items()):
        if caps["iam"] and caps["security"]:
            yield Violation(f"Group {group} can manage IAM ({', '.join(sorted(caps['iam']))}) and security controls "
                            f"({', '.join(sorted(caps['security']))})", resource_id=ctx.tenancy_id,
                            resource_name="tenancy policies", compartment_id=ctx.tenancy_id, check=group,
                            details={"group": group, "iam": sorted(caps["iam"]), "security": sorted(caps["security"])})
