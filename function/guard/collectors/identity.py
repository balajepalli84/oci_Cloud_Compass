from __future__ import annotations

from datetime import datetime, timezone

import oci

from .base import Collector, IGNORED_STATES, g, iso, list_all, register


def _age_days(times):
    now = datetime.now(timezone.utc)
    vals = [t for t in times if t]
    return int((now - min(vals)).total_seconds() // 86400) if vals else None


@register
class IamPolicy(Collector):
    resource_type = "iam_policy"
    description = "IAM policies and their statements (use any_match with attr '.' to test statements)."
    search_type = "policy"
    global_service = True
    attributes = {"statements": "list of policy statement strings", "statement_count": "number of statements",
                  "description": "policy description"}
    supports_get_one = True

    def _build(self, p):
        return self.make(p.id, p.name, p.compartment_id, p.lifecycle_state, p.time_created, p,
                         statements=list(p.statements or []), statement_count=len(p.statements or []),
                         description=p.description)

    def list_in_compartment(self, comp):
        ident = self.client(oci.identity.IdentityClient)
        return [self._build(p) for p in list_all(ident.list_policies, comp.id)]

    def get_one(self, rid: str):
        ident = self.client(oci.identity.IdentityClient)
        try:
            p = ident.get_policy(rid).data
        except oci.exceptions.ServiceError as e:
            if e.status == 404:
                return None
            raise
        return None if p.lifecycle_state in IGNORED_STATES else self._build(p)


@register
class IamUser(Collector):
    resource_type = "iam_user"
    description = ("IAM users of the tenancy's default identity domain: MFA, credential ages, group "
                   "membership. Users of non-default identity domains are not returned by this API.")
    tenancy_level = True
    global_service = True
    attributes = {
        "email": "email", "is_mfa_activated": "MFA enabled (federated users are managed by their IdP)",
        "is_federated": "user comes from a federated identity provider",
        "can_use_console_password": "capability", "can_use_api_keys": "capability",
        "can_use_auth_tokens": "capability", "can_use_customer_secret_keys": "capability",
        "api_key_count": "number of API keys", "oldest_api_key_age_days": "age of the oldest API key",
        "auth_token_count": "number of auth tokens", "oldest_auth_token_age_days": "age of oldest auth token",
        "customer_secret_key_count": "number of customer secret keys",
        "oldest_customer_secret_key_age_days": "age of the oldest customer secret key",
        "group_names": "groups the user belongs to", "is_tenancy_admin": "member of the Administrators group",
        "last_successful_login_time": "ISO timestamp, may be null",
        "email_verified": "the email address has been verified",
        "external_identifier": "identifier from an external identity provider, if any",
        "db_password_count": "number of IAM database passwords",
        "oldest_db_password_age_days": "age of the oldest IAM database password",
    }

    supports_get_one = True

    credential_fields = (
        "api_key_count", "oldest_api_key_age_days", "auth_token_count", "oldest_auth_token_age_days",
        "customer_secret_key_count", "oldest_customer_secret_key_age_days",
        "db_password_count", "oldest_db_password_age_days",
    )

    def _credentials(self, ident, u):
        keys = list_all(ident.list_api_keys, u.id) if g(u.capabilities, "can_use_api_keys", default=True) else []
        toks = list_all(ident.list_auth_tokens, u.id)
        secrets = list_all(ident.list_customer_secret_keys, u.id)
        db_passwords = list_all(ident.list_db_credentials, u.id)
        return keys, toks, secrets, db_passwords

    def _detail(self, ident, u, groups: dict, credentials=None) -> dict:
        tenancy = self.ctx.tenancy_id
        keys, toks, secrets, db_passwords = self._credentials(ident, u) if credentials is None else credentials
        mem = list_all(ident.list_user_group_memberships, compartment_id=tenancy, user_id=u.id)
        names = sorted(groups.get(m.group_id, m.group_id) for m in mem)
        c = u.capabilities
        return self.make(
            u.id, u.name, tenancy, u.lifecycle_state, u.time_created, u,
            email=u.email, is_mfa_activated=bool(u.is_mfa_activated),
            is_federated=bool(u.identity_provider_id),
            can_use_console_password=g(c, "can_use_console_password"),
            can_use_api_keys=g(c, "can_use_api_keys"), can_use_auth_tokens=g(c, "can_use_auth_tokens"),
            can_use_customer_secret_keys=g(c, "can_use_customer_secret_keys"),
            api_key_count=len(keys) if keys is not None else None, oldest_api_key_age_days=_age_days(k.time_created for k in (keys or [])),
            auth_token_count=len(toks) if toks is not None else None, oldest_auth_token_age_days=_age_days(t.time_created for t in (toks or [])),
            customer_secret_key_count=len(secrets) if secrets is not None else None,
            oldest_customer_secret_key_age_days=_age_days(s.time_created for s in (secrets or [])),
            group_names=names, is_tenancy_admin="Administrators" in names,
            last_successful_login_time=iso(g(u, "last_successful_login_time")),
            email_verified=bool(g(u, "email_verified")), external_identifier=g(u, "external_identifier"),
            db_password_count=len(db_passwords) if db_passwords is not None else None,
            oldest_db_password_age_days=_age_days(d.time_created for d in (db_passwords or [])))

    def list_in_compartment(self, comp):
        ident = self.client(oci.identity.IdentityClient)
        tenancy = self.ctx.tenancy_id
        users = [u for u in list_all(ident.list_users, tenancy) if u.lifecycle_state not in IGNORED_STATES]
        groups = {gr.id: gr.name for gr in list_all(ident.list_groups, tenancy)}
        return self.pmap(lambda u: self._detail(ident, u, groups), users)

    def collect_compartment(self, comp):
        ident = self.client(oci.identity.IdentityClient)
        tenancy = self.ctx.tenancy_id
        users = [u for u in list_all(ident.list_users, tenancy) if u.lifecycle_state not in IGNORED_STATES]
        groups = {gr.id: gr.name for gr in list_all(ident.list_groups, tenancy)}
        def read(user):
            credentials, credential_error = self.resource_result(tenancy, user.id, lambda: self._credentials(ident, user),
                                                                 resource_name=user.name)
            if credential_error:
                if credential_error["code"] not in ("DomainNotFound", "NotAuthorizedOrNotFound", "IdcsConversionError"):
                    return None, credential_error
                credential_error["unavailable_fields"] = self.credential_fields
                credentials = (None, None, None, None)
            resource, detail_error = self.resource_result(tenancy, user.id,
                                      lambda: self._detail(ident, user, groups, credentials), resource_name=user.name)
            return resource, detail_error or credential_error

        results = self.pmap(read, users)
        return [resource for resource, _ in results if resource], [error for _, error in results if error]

    def get_one(self, rid: str):
        ident = self.client(oci.identity.IdentityClient)
        try:
            u = ident.get_user(rid).data
        except oci.exceptions.ServiceError as e:
            if e.status == 404:
                return None
            raise
        if u.lifecycle_state in IGNORED_STATES:
            return None
        groups = {gr.id: gr.name for gr in list_all(ident.list_groups, self.ctx.tenancy_id)}
        return self._detail(ident, u, groups)


@register
class IamGroup(Collector):
    resource_type = "iam_group"
    description = ("IAM groups of the tenancy's default identity domain and their members. "
                   "Membership changes show up as member_names[] added/removed.")
    tenancy_level = True
    global_service = True
    attributes = {"description": "group description", "member_names": "names of the users in the group",
                  "member_count": "number of members", "is_admin_group": "the Administrators group"}

    def memberships(self, ident=None) -> tuple[list, dict[str, list[str]], dict[str, str]]:
        """(groups, {group_id: [user_id]}, {user_id: user_name}). The API needs a group or user filter,
        so this is one call per group (run in parallel)."""
        ident = ident or self.client(oci.identity.IdentityClient)
        tenancy = self.ctx.tenancy_id
        groups = [gr for gr in list_all(ident.list_groups, tenancy) if gr.lifecycle_state not in IGNORED_STATES]
        users = {u.id: u.name for u in list_all(ident.list_users, tenancy)}

        def members(gr):
            return [m.user_id for m in list_all(ident.list_user_group_memberships,
                                                compartment_id=tenancy, group_id=gr.id)]
        return groups, dict(zip((gr.id for gr in groups), self.pmap(members, groups))), users

    def list_in_compartment(self, comp):
        groups, members, users = self.memberships()
        return [self.make(
            gr.id, gr.name, self.ctx.tenancy_id, gr.lifecycle_state, gr.time_created, gr,
            description=gr.description,
            member_names=sorted(users.get(uid, uid) for uid in members[gr.id]),
            member_count=len(members[gr.id]), is_admin_group=gr.name == "Administrators")
            for gr in groups]


@register
class CompartmentResource(Collector):
    resource_type = "compartment"
    description = "Compartments themselves, for governance rules (naming, tagging, depth)."
    tenancy_level = True
    global_service = True
    attributes = {"path": "e.g. /prod/web", "depth": "0 for the root, 1 for top-level", "parent_id": "parent OCID",
                  "description": "description"}

    def list_in_compartment(self, comp):
        out = []
        for c in self.tree.by_id.values():
            out.append({
                "id": c.id, "name": c.name, "resource_type": self.resource_type, "region": self.region,
                "compartment_id": c.id, "compartment_path": c.path, "lifecycle_state": c.lifecycle_state,
                "time_created": c.time_created, "freeform_tags": c.freeform_tags,
                "defined_tags": c.defined_tags, "path": c.path, "depth": c.depth,
                "parent_id": c.parent_id, "description": c.description})
        return out
