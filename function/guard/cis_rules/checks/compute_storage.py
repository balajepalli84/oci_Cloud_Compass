"""CIS section 3 (Compute) and section 5 (Storage). Logic follows Oracle's CIS reports script (cis_reports.py)."""
from __future__ import annotations

from .registry import Violation, resource


# ---------------------------------------------------------------- 3. Compute
@resource("3.1", "compute_instance")
def check_3_1(instance, ctx):
    """The legacy (v1) instance metadata endpoint is disabled."""
    if instance.get("legacy_imds_endpoints_disabled") is not True:
        return Violation(f"Instance {instance['name']} still serves the legacy metadata endpoint (IMDSv1)")


@resource("3.2", "compute_instance")
def check_3_2(instance, ctx):
    """Secure Boot is enabled."""
    if instance.get("secure_boot_enabled") is not True:
        return Violation(f"Instance {instance['name']} does not use Secure Boot")


@resource("3.3", "compute_instance")
def check_3_3(instance, ctx):
    """In-transit encryption is enabled."""
    if instance.get("is_pv_encryption_in_transit_enabled") is not True:
        return Violation(f"Instance {instance['name']} does not encrypt boot and block volume traffic in transit")


# ---------------------------------------------------------------- 5. Storage
@resource("5.1.1", "object_storage_bucket")
def check_5_1_1(bucket, ctx):
    """No Object Storage bucket is publicly visible."""
    access = bucket.get("public_access_type")
    if access and access != "NoPublicAccess":
        return Violation(f"Bucket {bucket['name']} is public ({access})", details={"public_access_type": access})


def _no_cmk(item, kind):
    if not item.get("kms_key_id"):
        return Violation(f"{kind} {item['name']} is encrypted with an Oracle-managed key, not a customer-managed key")


@resource("5.1.2", "object_storage_bucket")
def check_5_1_2(bucket, ctx):
    """Buckets are encrypted with a customer-managed key."""
    return _no_cmk(bucket, "Bucket")


@resource("5.1.3", "object_storage_bucket")
def check_5_1_3(bucket, ctx):
    """Bucket versioning is enabled."""
    if bucket.get("versioning") != "Enabled":
        return Violation(f"Bucket {bucket['name']} does not have versioning enabled",
                         details={"versioning": bucket.get("versioning")})


@resource("5.2.1", "block_volume")
def check_5_2_1(volume, ctx):
    """Block volumes are encrypted with a customer-managed key."""
    return _no_cmk(volume, "Block volume")


@resource("5.2.2", "boot_volume")
def check_5_2_2(volume, ctx):
    """Boot volumes are encrypted with a customer-managed key."""
    return _no_cmk(volume, "Boot volume")


@resource("5.3.1", "file_system")
def check_5_3_1(fs, ctx):
    """File systems are encrypted with a customer-managed key."""
    return _no_cmk(fs, "File system")
