"""NIST IA-5 (credentials), SC-12/SC-28 (keys, encryption at rest), AC-3 (data sharing) and CP (backup) checks."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

import oci

from .common import GONE, config_hits, days_until, has_tag, metadata_hits, parse_time
from .registry import Violation, resource, scan, setting

PAR_WRITE = {"ObjectWrite", "ObjectReadWrite", "AnyObjectWrite", "AnyObjectReadWrite"}


# ---------------------------------------------------------------- AC-3 data sharing
@resource("AC-3.1", "object_storage_bucket")
def check_ac_3_1(bucket, ctx):
    """Report active PARs with excessive lifetime, write permission, or unrestricted bucket scope."""
    if not bucket.get("active_par_count"):
        return None
    max_days = int(setting(ctx, "AC-3.1", "max_days"))
    storage = ctx.client(oci.object_storage.ObjectStorageClient, region=bucket.get("region"))
    now = datetime.now(timezone.utc)
    for par in ctx.list_all(storage.list_preauthenticated_requests, bucket["namespace"], bucket["name"]):
        expires = parse_time(par.time_expires)
        if expires and expires <= now:
            continue
        left = (expires - now).days if expires else None
        multi_object = (par.access_type or "").startswith("AnyObject")
        scope = ("prefix" if par.object_name else "whole bucket") if multi_object else "single object"
        reasons = []
        if expires is None:
            reasons.append("has no verifiable expiry time")
        elif expires > now + timedelta(days=max_days):
            reasons.append(f"expires more than {max_days} days after this check")
        if par.access_type in PAR_WRITE:
            reasons.append("grants write access")
        if scope == "whole bucket":
            reasons.append("covers every object in the bucket")
        if reasons:
            yield Violation(f"Bucket {bucket['name']} PAR '{par.name}' {', '.join(reasons)}", check=par.id,
                            severity="HIGH" if par.access_type in PAR_WRITE else None,
                            details={"par": par.name, "access_type": par.access_type, "scope": scope,
                                     "object_name": par.object_name, "matched_conditions": reasons,
                                     "expires_at": expires.isoformat() if expires else None,
                                     "checked_at": now.isoformat(), "max_days": max_days,
                                     "expires_in_days": left})


@scan("AC-3.2", sharded=True)
def check_ac_3_2(ctx):
    """No container image repository is public."""
    artifacts = ctx.client(oci.artifacts.ArtifactsClient)
    for cid in ctx.compartment_ids:
        for repo in ctx.list_all(artifacts.list_container_repositories, compartment_id=cid):
            if repo.is_public and repo.lifecycle_state not in GONE:
                yield Violation(f"Container repository {repo.display_name} is public", resource_id=repo.id,
                                resource_name=repo.display_name, compartment_id=cid,
                                details={"is_public": repo.is_public, "image_count": getattr(repo, "image_count", None)})


# ---------------------------------------------------------------- IA-5 authenticators
def _secret_active(secret) -> bool:
    return (secret.get("lifecycle_state") or "ACTIVE") == "ACTIVE"


@resource("IA-5.1", "vault_secret")
def check_ia_5_1(secret, ctx):
    """A secret either expires or rotates."""
    rotation = (secret.get("rotation_status") or "").upper()
    rotates = bool(secret.get("next_rotation_time")) or rotation not in ("", "NOT_ENABLED", "DISABLED", "NONE")
    if _secret_active(secret) and not secret.get("time_of_expiry") and not rotates:
        return Violation(f"Secret {secret['name']} never expires and is not rotated",
                         details={"rotation_status": secret.get("rotation_status")})


@resource("IA-5.2", "vault_secret")
def check_ia_5_2(secret, ctx):
    """A secret is not expired and does not expire within warn_days."""
    left = days_until(secret.get("time_of_expiry"))
    warn = int(setting(ctx, "IA-5.2", "warn_days"))
    if _secret_active(secret) and left is not None and left <= warn:
        expired = left < 0
        return Violation(f"Secret {secret['name']} {'expired %d days ago' % -left if expired else 'expires in %d days' % left}",
                         details={"time_of_expiry": secret.get("time_of_expiry"), "days_left": left},
                         severity="HIGH" if expired else None)


@scan("IA-5.3", sharded=True)
def check_ia_5_3(ctx):
    """No instance keeps credentials in its metadata or cloud-init user_data."""
    compute = ctx.client(oci.core.ComputeClient)
    for cid in ctx.compartment_ids:
        for inst in ctx.list_all(compute.list_instances, cid):
            if inst.lifecycle_state in GONE:
                continue
            hits = metadata_hits(inst.metadata, inst.extended_metadata)
            if hits:
                yield Violation(f"Instance {inst.display_name} has credential-like values in "
                                f"{', '.join(h['key'] for h in hits)}", resource_id=inst.id,
                                resource_name=inst.display_name, compartment_id=cid, details={"findings": hits})


@scan("IA-5.4", sharded=True)
def check_ia_5_4(ctx):
    """No Functions application or function keeps credentials in its configuration."""
    fn = ctx.client(oci.functions.FunctionsManagementClient)
    for cid in ctx.compartment_ids:
        for app in ctx.list_all(fn.list_applications, cid, lifecycle_state="ACTIVE"):
            hits = config_hits(fn.get_application(app.id).data.config)
            if hits:
                yield Violation(f"Functions application {app.display_name} has plain-text credentials in its "
                                f"configuration ({', '.join(h['key'] for h in hits)})", resource_id=app.id,
                                resource_name=app.display_name, compartment_id=cid, details={"keys": hits})
            for summary in ctx.list_all(fn.list_functions, app.id, lifecycle_state="ACTIVE"):
                hits = config_hits(fn.get_function(summary.id).data.config)
                if hits:
                    yield Violation(f"Function {app.display_name}/{summary.display_name} has plain-text credentials "
                                    f"in its configuration ({', '.join(h['key'] for h in hits)})", resource_id=summary.id,
                                    resource_name=summary.display_name, compartment_id=cid,
                                    details={"application": app.display_name, "keys": hits})


# ---------------------------------------------------------------- SC-12, SC-28 keys and encryption at rest
@resource("SC-12.1", "kms_key")
def check_sc_12_1(key, ctx):
    """Vault keys are HSM-protected."""
    if (key.get("lifecycle_state") or "ENABLED") == "ENABLED" and key.get("protection_mode") == "SOFTWARE":
        return Violation(f"Key {key['name']} is protected by software, not an HSM",
                         details={"vault_id": key.get("vault_id"), "algorithm": key.get("algorithm")})


@resource("SC-28.1", "autonomous_database")
def check_sc_28_1(adb, ctx):
    """Autonomous Databases use a customer-managed key."""
    if adb.get("lifecycle_state") in GONE or adb.get("is_free_tier"):
        return None
    if not adb.get("kms_key_id"):
        return Violation(f"Autonomous Database {adb['name']} uses an Oracle-managed key", details={"kms_key_id": adb.get("kms_key_id")})


@resource("SC-28.2", "db_system")
def check_sc_28_2(db, ctx):
    """DB systems use a customer-managed key."""
    if db.get("lifecycle_state") not in GONE and not db.get("kms_key_id"):
        return Violation(f"DB system {db['name']} uses an Oracle-managed key", details={"kms_key_id": db.get("kms_key_id")})


# ---------------------------------------------------------------- CP backup and recovery
@resource("CP-9.1", "block_volume")
def check_cp_9_1(volume, ctx):
    """Attached block volumes have a backup policy."""
    if volume.get("is_attached") and volume.get("has_backup_policy") is False:
        return Violation(f"Block volume {volume['name']} has no backup policy",
                         details={"is_attached": True, "has_backup_policy": False, "volume_group_id": volume.get("volume_group_id")})


@resource("CP-9.2", "boot_volume")
def check_cp_9_2(volume, ctx):
    """Attached boot volumes have a backup policy."""
    if volume.get("is_attached") and volume.get("has_backup_policy") is False:
        return Violation(f"Boot volume {volume['name']} has no backup policy", details={"is_attached": True, "has_backup_policy": False})


@resource("CP-9.3", "db_system")
def check_cp_9_3(db, ctx):
    """Every database on a DB system has automatic backups enabled."""
    if db.get("lifecycle_state") in GONE:
        return
    client = ctx.client(oci.database.DatabaseClient, region=db.get("region"))
    for database in ctx.list_all(client.list_databases, compartment_id=db["compartment_id"], system_id=db["id"]):
        config = database.db_backup_config
        if database.lifecycle_state == "AVAILABLE" and not (config and config.auto_backup_enabled):
            yield Violation(f"Database {database.db_name} on DB system {db['name']} has no automatic backups",
                            check=database.id, details={"database": database.db_name, "database_id": database.id,
                                                        "auto_backup_enabled": config.auto_backup_enabled if config else None})


@resource("CP-6.1", "object_storage_bucket")
def check_cp_6_1(bucket, ctx):
    """Critical buckets (name_regex) replicate to another region."""
    if re.search(setting(ctx, "CP-6.1", "name_regex"), bucket.get("name") or "") and bucket.get("replication_enabled") is False:
        return Violation(f"Bucket {bucket['name']} is not replicated to another region", details={"replication_enabled": False})


@resource("CP-10.1", "autonomous_database")
def check_cp_10_1(adb, ctx):
    """Production Autonomous Databases (by tag) have Data Guard."""
    if adb.get("lifecycle_state") in GONE or adb.get("is_free_tier"):
        return None
    if has_tag(adb, setting(ctx, "CP-10.1", "tag_key"), setting(ctx, "CP-10.1", "tag_values")) \
            and not adb.get("is_data_guard_enabled"):
        return Violation(f"Production Autonomous Database {adb['name']} has no Data Guard standby",
                         details={"is_data_guard_enabled": adb.get("is_data_guard_enabled"),
                                  "matched_tag_key": setting(ctx, "CP-10.1", "tag_key")})
