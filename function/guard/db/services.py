"""The OCI service each resource type, OCID or Audit event belongs to (the 's:' facet and service indexes)."""
from __future__ import annotations

BY_TYPE = {
    "compute_instance": "compute", "boot_volume": "blockstorage", "block_volume": "blockstorage",
    "object_storage_bucket": "objectstorage", "file_system": "filestorage",
    "vcn": "network", "subnet": "network", "internet_gateway": "network", "security_list": "network",
    "network_security_group": "network", "load_balancer": "loadbalancer",
    "iam_policy": "identity", "iam_user": "identity", "iam_group": "identity", "compartment": "identity",
    "identity_domain": "identity", "vault": "kms", "kms_key": "kms", "vault_secret": "vault",
    "cloud_guard": "cloudguard", "autonomous_database": "database", "db_system": "database",
    "oke_cluster": "containerengine", "api_gateway": "apigateway",
    "integration_instance": "integration", "analytics_instance": "analytics",
}
BY_OCID_TYPE = {
    "instance": "compute", "bootvolume": "blockstorage", "volume": "blockstorage", "bucket": "objectstorage",
    "filesystem": "filestorage", "vcn": "network", "subnet": "network", "securitylist": "network",
    "networksecuritygroup": "network", "internetgateway": "network", "loadbalancer": "loadbalancer",
    "policy": "identity", "user": "identity", "group": "identity", "compartment": "identity",
    "tenancy": "identity", "domain": "identity", "vault": "kms", "key": "kms", "autonomousdatabase": "database",
    "dbsystem": "database", "database": "database", "cluster": "containerengine",
}


def of_type(rtype: str | None, resource_id: str | None = None) -> str:
    """Service for a collected resource type, else from the OCID ('ocid1.<type>.'), else 'other'."""
    if rtype in BY_TYPE:
        return BY_TYPE[rtype]
    parts = (resource_id or "").split(".")
    if len(parts) > 2 and parts[0].startswith("ocid"):
        return BY_OCID_TYPE.get(parts[1], parts[1] or "other")
    return "other"


def of_event(event_name: str | None, resource_id: str | None = None) -> str:
    """'com.oraclecloud.identityControlPlane.UpdateUser' -> 'identitycontrolplane'."""
    parts = (event_name or "").split(".")
    if len(parts) >= 4 and parts[0] == "com":
        return parts[2].lower()
    return of_type(None, resource_id)
