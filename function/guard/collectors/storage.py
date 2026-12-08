from __future__ import annotations

from datetime import datetime, timezone

import oci

from .base import Collector, IGNORED_STATES, g, list_all, register


@register
class ObjectStorageBucket(Collector):
    resource_type = "object_storage_bucket"
    description = "Object Storage buckets: public access, encryption key, versioning, replication, PARs."
    search_type = "bucket"
    attributes = {
        "public_access_type": "NoPublicAccess | ObjectRead | ObjectReadWithoutList",
        "is_public": "true when public_access_type is not NoPublicAccess",
        "kms_key_id": "customer-managed key OCID, if any",
        "uses_customer_managed_key": "true when a kms_key_id is set",
        "versioning": "Enabled | Suspended | Disabled",
        "object_events_enabled": "emits object events",
        "replication_enabled": "replication policy present",
        "storage_tier": "Standard | Archive",
        "is_read_only": "bucket is read only",
        "active_par_count": "active pre-authenticated requests (null if the principal cannot list PARs)",
        "namespace": "Object Storage namespace",
    }

    def _namespace(self):
        return self.cached("ns", lambda: self.client(oci.object_storage.ObjectStorageClient)
                           .get_namespace().data)

    supports_get_one = True

    def _build(self, os_, ns: str, d, name: str, comp_id: str) -> dict:
        par_count = None
        try:
            now = datetime.now(timezone.utc)
            par_count = sum(1 for p in list_all(os_.list_preauthenticated_requests, ns, name)
                            if p.time_expires is None or p.time_expires > now)
        except oci.exceptions.ServiceError:
            pass
        return self.make(
            d.id or f"{ns}/{name}", name, comp_id, "ACTIVE", d.time_created, d,
            namespace=ns, public_access_type=d.public_access_type,
            is_public=d.public_access_type != "NoPublicAccess",
            kms_key_id=d.kms_key_id, uses_customer_managed_key=bool(d.kms_key_id),
            versioning=d.versioning, object_events_enabled=bool(d.object_events_enabled),
            replication_enabled=bool(d.replication_enabled), storage_tier=d.storage_tier,
            is_read_only=bool(g(d, "is_read_only", default=False)), active_par_count=par_count)

    def list_in_compartment(self, comp):
        os_ = self.client(oci.object_storage.ObjectStorageClient)
        ns = self._namespace()
        return [self._build(os_, ns, os_.get_bucket(ns, b.name).data, b.name, comp.id)
                for b in list_all(os_.list_buckets, ns, comp.id, fields=["tags"])]

    def collect_compartment(self, comp):
        os_ = self.client(oci.object_storage.ObjectStorageClient)
        ns = self._namespace()
        results = [self.resource_result(comp.id, g(b, "id") or f"{ns}/{b.name}",
                   lambda: self._build(os_, ns, os_.get_bucket(ns, b.name).data, b.name, comp.id),
                   resource_name=b.name)
                   for b in list_all(os_.list_buckets, ns, comp.id, fields=["tags"])]
        return [resource for resource, _ in results if resource], [error for _, error in results if error]

    def get_one(self, rid: str):
        """The real-time path identifies a bucket by NAME (an Audit event for a bucket names it, and the
        Object Storage API reads buckets by namespace and name). A bucket OCID cannot be read directly."""
        os_ = self.client(oci.object_storage.ObjectStorageClient)
        ns = self._namespace()
        try:
            d = os_.get_bucket(ns, rid).data
        except oci.exceptions.ServiceError as e:
            if e.status == 404:
                return None
            raise
        return self._build(os_, ns, d, d.name, d.compartment_id)


class _VolumeBase(Collector):
    def _backup_assigned(self, bs, volume_id):
        try:
            a = bs.get_volume_backup_policy_asset_assignment(volume_id).data
            return [x.policy_id for x in a]
        except oci.exceptions.ServiceError:
            return None


@register
class BlockVolume(_VolumeBase):
    resource_type = "block_volume"
    description = "Block volumes: encryption key, backup policy assignment, attachment state."
    search_type = "volume"
    attributes = {
        "size_in_gbs": "size", "vpus_per_gb": "performance units",
        "kms_key_id": "customer-managed key OCID, if any",
        "uses_customer_managed_key": "true when a kms_key_id is set",
        "has_backup_policy": "a backup policy is assigned (null if unknown)",
        "backup_policy_ids": "assigned backup policy OCIDs",
        "is_attached": "attached to an instance", "volume_group_id": "volume group, if any",
        "availability_domain": "availability domain",
    }

    def list_in_compartment(self, comp):
        bs = self.client(oci.core.BlockstorageClient)
        compute = self.client(oci.core.ComputeClient)
        attached = {a.volume_id for a in list_all(compute.list_volume_attachments, comp.id)
                    if a.lifecycle_state in ("ATTACHED", "ATTACHING")}
        out = []
        for v in list_all(bs.list_volumes, compartment_id=comp.id):
            if v.lifecycle_state in IGNORED_STATES:
                continue
            pol = self._backup_assigned(bs, v.id)
            out.append(self.make(
                v.id, v.display_name, v.compartment_id, v.lifecycle_state, v.time_created, v,
                size_in_gbs=v.size_in_gbs, vpus_per_gb=v.vpus_per_gb, kms_key_id=v.kms_key_id,
                uses_customer_managed_key=bool(v.kms_key_id),
                has_backup_policy=None if pol is None else bool(pol), backup_policy_ids=pol or [],
                is_attached=v.id in attached, volume_group_id=v.volume_group_id,
                availability_domain=v.availability_domain))
        return out


@register
class BootVolume(_VolumeBase):
    resource_type = "boot_volume"
    description = "Boot volumes: encryption key, backup policy assignment, attachment state."
    search_type = "bootvolume"
    attributes = dict(BlockVolume.attributes, image_id="source image OCID")

    def list_in_compartment(self, comp):
        bs = self.client(oci.core.BlockstorageClient)
        compute = self.client(oci.core.ComputeClient)
        out = []
        for ad in self.availability_domains():
            attached = {a.boot_volume_id for a in list_all(compute.list_boot_volume_attachments,
                                                            availability_domain=ad, compartment_id=comp.id)
                        if a.lifecycle_state in ("ATTACHED", "ATTACHING")}
            for v in list_all(bs.list_boot_volumes, availability_domain=ad, compartment_id=comp.id):
                if v.lifecycle_state in IGNORED_STATES:
                    continue
                pol = self._backup_assigned(bs, v.id)
                out.append(self.make(
                    v.id, v.display_name, v.compartment_id, v.lifecycle_state, v.time_created, v,
                    size_in_gbs=v.size_in_gbs, vpus_per_gb=v.vpus_per_gb, kms_key_id=v.kms_key_id,
                    uses_customer_managed_key=bool(v.kms_key_id),
                    has_backup_policy=None if pol is None else bool(pol), backup_policy_ids=pol or [],
                    is_attached=v.id in attached, volume_group_id=g(v, "volume_group_id"),
                    availability_domain=v.availability_domain, image_id=v.image_id))
        return out
