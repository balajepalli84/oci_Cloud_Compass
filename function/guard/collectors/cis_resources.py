"""Resource types added for the CIS checks: identity domains, Integration and Analytics instances, file systems."""
from __future__ import annotations

import oci

from .base import Collector, IGNORED_STATES, g, list_all, register


@register
class IdentityDomain(Collector):
    resource_type = "identity_domain"
    description = "Identity domains and their default password policy (CIS 1.4-1.6)."
    tenancy_level = True
    global_service = True
    attributes = {
        "domain_type": "DEFAULT | SECONDARY | ...", "url": "domain endpoint",
        "password_min_length": "minimum password length (null when unreadable)",
        "password_expires_after_days": "days until a password expires (null or 0 = never)",
        "password_history_count": "previous passwords that cannot be reused",
        "password_policy_error": "why the password policy could not be read, if it could not",
    }

    def list_in_compartment(self, comp):
        ident = self.client(oci.identity.IdentityClient)
        domains = [d for c in [self.ctx.tenancy_id, *self.tree.by_id] for d in self._domains(ident, c)]
        return [self._build(d) for d in {d.id: d for d in domains}.values()]

    def _domains(self, ident, compartment_id):
        try:
            return [d for d in list_all(ident.list_domains, compartment_id) if d.lifecycle_state not in IGNORED_STATES]
        except oci.exceptions.ServiceError as e:
            if e.status == 404:
                return []
            raise

    def _build(self, d) -> dict:
        policy, error = None, None
        try:
            # "PasswordPolicy" is the id of the domain's default policy (the one the CIS benchmark checks).
            client = self.client(oci.identity_domains.IdentityDomainsClient, service_endpoint=d.url)
            policy = client.get_password_policy("PasswordPolicy").data
        except oci.exceptions.ServiceError as e:
            error = f"{e.status} {e.code}"
        return self.make(d.id, d.display_name, d.compartment_id, d.lifecycle_state, d.time_created, d,
                         domain_type=d.type, url=d.url,
                         password_min_length=g(policy, "min_length"),
                         password_expires_after_days=g(policy, "password_expires_after"),
                         password_history_count=g(policy, "num_passwords_in_history"),
                         password_policy_error=error)


@register
class IntegrationInstance(Collector):
    resource_type = "integration_instance"
    description = "Oracle Integration Cloud instances and their network access rules (CIS 2.6)."
    search_type = "integrationinstance"
    attributes = {"network_endpoint_details": "allow-list configuration, null when access is unrestricted",
                  "allowed_ips": "allow-listed CIDRs and IPs"}

    def list_in_compartment(self, comp):
        client = self.client(oci.integration.IntegrationInstanceClient)
        out = []
        for i in list_all(client.list_integration_instances, comp.id):
            if i.lifecycle_state in IGNORED_STATES:
                continue
            details = oci.util.to_dict(i.network_endpoint_details) if i.network_endpoint_details else None
            out.append(self.make(i.id, i.display_name, i.compartment_id, i.lifecycle_state, i.time_created, i,
                                 network_endpoint_details=details,
                                 allowed_ips=list((details or {}).get("allowlisted_http_ips") or [])))
        return out


@register
class AnalyticsInstance(Collector):
    resource_type = "analytics_instance"
    description = "Oracle Analytics Cloud instances and their network endpoint (CIS 2.7)."
    search_type = "analyticsinstance"
    attributes = {"network_endpoint_type": "PUBLIC | PRIVATE", "whitelisted_ips": "allow-listed IPs for a public endpoint"}

    def list_in_compartment(self, comp):
        client = self.client(oci.analytics.AnalyticsClient)
        out = []
        for a in list_all(client.list_analytics_instances, comp.id):
            if a.lifecycle_state in IGNORED_STATES:
                continue
            endpoint = a.network_endpoint_details
            out.append(self.make(a.id, a.name, a.compartment_id, a.lifecycle_state, a.time_created, a,
                                 network_endpoint_type=g(endpoint, "network_endpoint_type"),
                                 whitelisted_ips=list(g(endpoint, "whitelisted_ips", default=[]))))
        return out


@register
class FileSystem(Collector):
    resource_type = "file_system"
    description = "File Storage file systems and their encryption key (CIS 5.3.1)."
    search_type = "filesystem"
    attributes = {"kms_key_id": "customer-managed key OCID, if any", "uses_customer_managed_key": "kms_key_id is set",
                  "availability_domain": "availability domain"}

    def list_in_compartment(self, comp):
        client = self.client(oci.file_storage.FileStorageClient)
        out = []
        for ad in self.availability_domains():
            for f in list_all(client.list_file_systems, comp.id, ad):
                if f.lifecycle_state in IGNORED_STATES:
                    continue
                out.append(self.make(f.id, f.display_name, f.compartment_id, f.lifecycle_state, f.time_created, f,
                                     kms_key_id=f.kms_key_id or None, uses_customer_managed_key=bool(f.kms_key_id),
                                     availability_domain=ad))
        return out
