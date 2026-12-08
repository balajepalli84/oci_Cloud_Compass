"""Inventory privileged identities through each identity domain's authoritative endpoint."""
from guard.builtin_plugins_policy import privileged_statement
from concurrent.futures import ThreadPoolExecutor

import re

import oci

from guard.plugin_api import Violation, scan_check


def domains(ctx):
    identity = ctx.client(oci.identity.IdentityClient, ctx.home_region)
    def discover(compartment):
        return ctx.list_all(identity.list_domains, compartment, lifecycle_state="ACTIVE")
    found = {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        for page in pool.map(discover, set(ctx.compartment_ids)):
            found.update((domain.id, domain) for domain in page)
    for domain in found.values():
        if ctx.time_remaining() <= 0:
            raise TimeoutError("Identity domain inventory exceeded its time budget")
        yield domain, ctx.client(oci.identity_domains.IdentityDomainsClient,
                                 region=domain.home_region, service_endpoint=domain.home_region_url or domain.url)


def scim_pages(call, **params):
    start = 1
    while True:
        page = call(start_index=start, count=100, **params).data
        yield from page.resources
        start += len(page.resources)
        if start > page.total_results:
            return
        if not page.resources:
            raise RuntimeError("Identity domain returned a partial page with no next result")


def credential_dates(client, cache, domain_id, user):
    key = ("credential_dates", domain_id, user)
    if key in cache:
        return cache[key]
    import json
    filters = {"filter": "user.value eq " + json.dumps(user), "attributes": "id,ocid,user,meta"}
    def collect(source):
        kind, call = source
        try:
            return [{"kind": kind, "id": c.id, "ocid": c.ocid,
                     "created": str(c.meta.created) if c.meta.created else None,
                     "updated": str(c.meta.last_modified) if c.meta.last_modified else None}
                    for c in scim_pages(call, **filters) if c.meta], None
        except oci.exceptions.ServiceError as exc:
            return [], f"{kind} (OCI {exc.status})"
    sources = [("API signing key", client.list_api_keys), ("Auth token", client.list_auth_tokens),
               ("Customer secret key", client.list_customer_secret_keys),
               ("OAuth client credential", client.list_o_auth2_client_credentials),
               ("SMTP credential", client.list_smtp_credentials)]
    credentials, unavailable = [], []
    with ThreadPoolExecutor(max_workers=3) as pool:
        for dates, error in pool.map(collect, sources):
            credentials.extend(dates)
            if error:
                unavailable.append(error)
    cache[key] = {"credentials": credentials,
                  "credential_note": "Could not read " + ", ".join(unavailable) if unavailable else ""}
    return cache[key]


def finding(domain, principal, kind, access, origin, credential_info=None):
    name = getattr(principal, "display_name", None) or getattr(principal, "user_name", None) or principal.id
    return Violation(f"{kind} has {access}", resource_id=principal.ocid or f"{domain.id}/{kind}/{principal.id}",
                     resource_name=name, compartment_id=domain.compartment_id, check=origin,
                     details={**(credential_info or {}), "domain": domain.display_name, "domain_id": domain.id, "home_region": domain.home_region,
                              "scim_id": principal.id, "client_id": getattr(principal,"name",None) if kind == "Confidential application" else None,
                              "created": str(principal.meta.created) if principal.meta and principal.meta.created else None,
                              "updated": str(principal.meta.last_modified) if principal.meta and principal.meta.last_modified else None,
                              "principal_type": kind, "access": access, "source": origin})


def group_members(client, group):
    return scim_pages(client.list_users, filter=f'groups.value eq "{group.id}"', attributes="id,ocid,meta,userName")


@scan_check("risk_domain_admin", scope="tenancy")
def domain_admin(ctx):
    """Confidential applications, users and groups assigned Identity Domain Administrator."""
    for domain, client in domains(ctx):
        roles = scim_pages(client.list_app_roles, filter='displayName eq "Identity Domain Administrator"',
                           attributes="id,displayName,adminRole")
        roles = [role for role in roles if role.admin_role]
        role_names = {role.id: role.display_name for role in roles}
        seen_apps = set()
        app_permissions = {}
        confidential = {}
        for app in scim_pages(client.list_apps,
                              attributes="id,ocid,meta,displayName,name,active,clientType,isOAuthClient,grantedAppRoles,allowedScopes,trustScope"):
            if (app.client_type or "").lower() != "confidential":
                continue
            if getattr(app, "is_o_auth_client", None) is not False:
                confidential[app.id] = app
            app_permissions[app.id] = {
                "application_roles": [{"role":g.display or role_names.get(g.value) or g.value, "application":g.app_name,
                                       "id":g.value} for g in app.granted_app_roles or []],
                "oauth_scopes": [scope.fqs for scope in getattr(app,"allowed_scopes",None) or [] if scope.fqs],
                "scope_trust":getattr(app,"trust_scope",None), "active":getattr(app,"active",None)}
            for grant in app.granted_app_roles or []:
                if grant.value in role_names:
                    seen_apps.add((app.id, grant.value))
                    yield finding(domain, app, "Confidential application", role_names[grant.value], grant.value, {**app_permissions[app.id], "role_id":grant.value, "source_label":"Direct role assignment in " + domain.display_name})
        for role in roles:
            start = 1
            while True:
                members = client.get_app_role(role.id, attributes=f"members[startIndex={start}&count=100]").data.members or []
                for member in members:
                    kind = member.type.lower()
                    if kind in ("app", "application", "client"):
                        if (member.value, role.id) in seen_apps:
                            continue
                        principal = client.get_app(member.value, attributes="id,ocid,meta,displayName,name,active,clientType").data
                        if (principal.client_type or "").lower() != "confidential":
                            continue
                        seen_apps.add((principal.id, role.id))
                        label = "Confidential application"
                    elif kind == "user":
                        principal = client.get_user(member.value, attributes="id,ocid,meta,userName").data
                        label = "User"
                    elif kind == "group":
                        principal = client.get_group(member.value, attributes="id,ocid,meta,displayName").data
                        label = "Group"
                        for user in group_members(client, principal):
                            yield finding(domain, user, "User", role.display_name, principal.id, {**credential_dates(client,ctx.cache,domain.id,user.id), "role_id":role.id, "group_ocid":principal.ocid, "source_label":f"Group · {principal.display_name} in {domain.display_name}"})
                    else:
                        continue
                    yield finding(domain, principal, label, role.display_name, role.id,
                                  {**(credential_dates(client,ctx.cache,domain.id,principal.id) if label == "User" else app_permissions.get(principal.id, {})),
                                   **({"active": getattr(principal, "active", None)} if label == "Confidential application" else {}),
                                   "role_id":role.id, "source_label":"Direct role assignment in " + domain.display_name})
                if len(members) < 100:
                    break
                start += len(members)
        privileged_ids = {app_id for app_id, _ in seen_apps}
        for app_id, app in confidential.items():
            if app_id not in privileged_ids and app_permissions[app_id]["application_roles"]:
                yield finding(domain, app, "Confidential application", "Client secret rotation review", "client-secret-review", app_permissions[app_id])




def policy_groups(policies):
    for policy in policies:
        for statement in policy.statements:
            match = privileged_statement(statement)
            if match:
                for subject in match[1].split(","):
                    yield subject.strip().removeprefix("id ").replace("'", "").casefold(), policy, match[2].lower(), match[3], statement


@scan_check("risk_tenancy_admin", scope="tenancy")
def tenancy_admin(ctx):
    """Members of Administrators and groups granted tenancy-wide management of resources or IAM policies."""
    identity = ctx.client(oci.identity.IdentityClient, ctx.home_region)
    from guard.high_risk_items import CROSS
    from datetime import datetime, timedelta, timezone
    limits = ctx.client(oci.limits_increase.LimitsIncreaseClient, ctx.home_region)
    cutoff = datetime.now(timezone.utc) - timedelta(days=90)
    page = None
    while True:
        result = limits.list_limits_increase_item_requests(ctx.tenancy_id, lifecycle_state="SUCCEEDED",
                    sort_by="timeCreated", sort_order="DESC", limit=100, **({"page":page} if page else {}))
        rows = result.data.items
        for item in rows:
            if item.time_created < cutoff or item.current_value is None or item.value is None or item.value <= item.current_value:
                continue
            yield Violation("Service limit increased", resource_id=item.id, resource_name=item.limit_name,
                            compartment_id=item.compartment_id, check=item.id,
                            details={"principal_type":"Service limit increase", "access":f"{item.service_name} · {item.limit_name}: {item.current_value} → {item.value}",
                                     "source":item.limits_increase_request_id,"home_region":item.region,"created":item.time_created.isoformat()})
        page = result.next_page
        if not page or (rows and rows[-1].time_created < cutoff):
            break
    root_policies = ctx.list_all(identity.list_policies, ctx.tenancy_id)
    grants = list(policy_groups(root_policies))
    for compartment in sorted(set(ctx.compartment_ids) | {ctx.tenancy_id}):
        policies = root_policies if compartment == ctx.tenancy_id else ctx.list_all(identity.list_policies, compartment)
        for policy in policies:
            for statement in policy.statements:
                broad_policy = re.match(r"^allow\s+(?:dynamic-group|any-user|service)\b.+?\bto\s+manage\s+(?:all-resources|policies)\s+in\s+tenancy\b", " ".join(statement.split()), re.I)
                if CROSS.search(statement) or broad_policy:
                    yield Violation("Privileged IAM policy", resource_id=policy.id, resource_name=policy.name,
                                    compartment_id=compartment, check=statement,
                                    details={"principal_type":"Policy","access":statement,"policy_statements":[statement],"source":"Cross-tenancy IAM policy" if CROSS.search(statement) else "Tenancy-wide management policy",
                                             "created":str(policy.time_created),"compartment":compartment})
    for subject, policy, resource, condition, statement in grants:
        access = f"manage {resource} in tenancy" + (f" {condition}" if condition else "")
        yield Violation("Policy grants " + access, resource_id=policy.id, resource_name=policy.name,
                        compartment_id=policy.compartment_id, check=subject + "/" + access,
                        details={"principal_type":"Policy","access":access,"source":subject,"source_label":"IAM policy subject · "+subject,"policy_statements":[statement],
                                 "created":str(policy.time_created) if policy.time_created else None,
                                 "updated":str(policy.time_modified) if getattr(policy,"time_modified",None) else None})
    for domain, client in domains(ctx):
        for group in scim_pages(client.list_groups, attributes="id,ocid,meta,displayName"):
            name = group.display_name.casefold()
            default = domain.display_name.casefold() == "default"
            names = {f"{domain.display_name.casefold()}/{name}", (group.ocid or "").casefold()}
            if default:
                names.add(name)
            sources = {}
            if default and name == "administrators":
                sources[group.id] = ("Administrators group membership", {"group_ocid":group.ocid, "source_label":f"Group · {group.display_name} in {domain.display_name}"})
            for subject, policy, resource, condition, statement in grants:
                if subject in names:
                    origin = f"{policy.id}/{resource}" + (f"/{condition}" if condition else "")
                    access = f"tenancy-wide manage {resource}" + (f" ({condition})" if condition else "")
                    if origin in sources:
                        sources[origin][1]["policy_statements"].append(statement)
                        continue
                    sources[origin] = (access, {"policy_id": policy.id, "policy_name": policy.name,
                                                "policy_tenancy_id": ctx.tenancy_id, "policy_statements":[statement],
                                                "group_ocid":group.ocid, "source_label":f"Group · {group.display_name} in {domain.display_name}"})
            if sources:
                users = list(group_members(client, group))
                for origin, (access, policy_ref) in sources.items():
                    yield finding(domain, group, "Group", access, origin, policy_ref)
                    for user in users:
                        yield finding(domain, user, "User", access, f"{group.id}/{origin}",
                                      {**credential_dates(client,ctx.cache,domain.id,user.id), **policy_ref})
