from __future__ import annotations

import oci

from .base import Collector, IGNORED_STATES, g, list_all, register


@register
class AutonomousDatabase(Collector):
    resource_type = "autonomous_database"
    description = "Autonomous Databases: network exposure, ACLs, mTLS, encryption key, Data Safe."
    search_type = "autonomousdatabase"
    attributes = {
        "has_private_endpoint": "uses a private endpoint (subnet)",
        "is_publicly_accessible": "no private endpoint",
        "is_access_control_enabled": "ACL enabled", "whitelisted_ips": "ACL entries",
        "allows_all_ips": "public endpoint with no ACL (open to the internet)",
        "is_mtls_connection_required": "mTLS required", "kms_key_id": "customer-managed key",
        "uses_customer_managed_key": "true when a kms_key_id is set",
        "data_safe_status": "REGISTERED | NOT_REGISTERED", "db_workload": "OLTP | DW | AJD | APEX",
        "is_free_tier": "free tier", "is_dedicated": "Exadata dedicated infrastructure",
        "is_data_guard_enabled": "Data Guard enabled", "subnet_id": "private endpoint subnet",
        "nsg_ids": "network security groups",
    }

    supports_get_one = True

    def _build(self, a) -> dict:
        private = bool(a.subnet_id or a.private_endpoint)
        acl = list(a.whitelisted_ips or [])
        return self.make(
            a.id, a.display_name, a.compartment_id, a.lifecycle_state, a.time_created, a,
            has_private_endpoint=private, is_publicly_accessible=not private,
            is_access_control_enabled=bool(a.is_access_control_enabled), whitelisted_ips=acl,
            allows_all_ips=(not private) and not a.is_access_control_enabled,
            is_mtls_connection_required=bool(a.is_mtls_connection_required),
            kms_key_id=a.kms_key_id, uses_customer_managed_key=bool(a.kms_key_id),
            data_safe_status=a.data_safe_status, db_workload=a.db_workload,
            is_free_tier=bool(a.is_free_tier), is_dedicated=bool(a.is_dedicated),
            is_data_guard_enabled=bool(g(a, "is_data_guard_enabled", default=False)),
            subnet_id=a.subnet_id, nsg_ids=list(a.nsg_ids or []))

    def list_in_compartment(self, comp):
        db = self.client(oci.database.DatabaseClient)
        return [self._build(a) for a in list_all(db.list_autonomous_databases, comp.id)
                if a.lifecycle_state not in IGNORED_STATES]

    def get_one(self, rid: str):
        db = self.client(oci.database.DatabaseClient)
        try:
            a = db.get_autonomous_database(rid).data
        except oci.exceptions.ServiceError as e:
            if e.status == 404:
                return None
            raise
        return None if a.lifecycle_state in IGNORED_STATES else self._build(a)


@register
class DbSystem(Collector):
    resource_type = "db_system"
    description = "VM/BM/Exadata DB systems: subnet exposure, edition, storage, key."
    search_type = "dbsystem"
    attributes = {
        "subnet_id": "client subnet", "subnet_name": "client subnet name",
        "subnet_is_public": "client subnet allows public IPs", "nsg_ids": "network security groups",
        "shape": "shape", "database_edition": "edition", "version": "DB version",
        "license_model": "LICENSE_INCLUDED | BRING_YOUR_OWN_LICENSE", "kms_key_id": "customer-managed key",
        "uses_customer_managed_key": "true when a kms_key_id is set",
    }

    def list_in_compartment(self, comp):
        db = self.client(oci.database.DatabaseClient)
        out = []
        for d in list_all(db.list_db_systems, comp.id):
            if d.lifecycle_state in IGNORED_STATES:
                continue
            s = self.subnet_info(d.subnet_id) or {}
            out.append(self.make(
                d.id, d.display_name, d.compartment_id, d.lifecycle_state, d.time_created, d,
                subnet_id=d.subnet_id, subnet_name=s.get("name"), subnet_is_public=s.get("is_public"),
                nsg_ids=list(d.nsg_ids or []), shape=d.shape,
                database_edition=g(d, "database_edition"), version=g(d, "version"),
                license_model=g(d, "license_model"), kms_key_id=g(d, "kms_key_id"),
                uses_customer_managed_key=bool(g(d, "kms_key_id"))))
        return out
