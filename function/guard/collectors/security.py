from __future__ import annotations

import oci

from .base import age_days, Collector, IGNORED_STATES, deletion_metadata, g, iso, list_all, register


@register
class Vault(Collector):
    resource_type = "vault"
    description = "KMS vaults."
    search_type = "vault"
    attributes = {"vault_type": "DEFAULT | VIRTUAL_PRIVATE | EXTERNAL", "management_endpoint": "endpoint",
                  "is_private": "virtual private vault"}

    def _build(self, v):
        return self.make(v.id, v.display_name, v.compartment_id, v.lifecycle_state, v.time_created, v,
                         vault_type=v.vault_type, management_endpoint=v.management_endpoint,
                         is_private=v.vault_type == "VIRTUAL_PRIVATE")

    def list_in_compartment(self, comp):
        kv = self.client(oci.key_management.KmsVaultClient)
        return [self._build(v) for v in list_all(kv.list_vaults, comp.id)]

    def collect_compartment(self, comp):
        resources, errors = self.list_in_compartment(comp), []
        expected = {r["resource_id"] for r in self.previous if r["compartment_id"] == comp.id}
        for rid in sorted(expected - {r["id"] for r in resources}):
            # Lists can omit a vault during deletion. A 404 is still ambiguous.
            kv = self.client(oci.key_management.KmsVaultClient)
            vault, error = self.resource_result(comp.id, rid, lambda: kv.get_vault(rid).data)
            if error:
                errors.append(error)
            elif vault.id == rid and vault.compartment_id == comp.id:
                resources.append(self._build(vault))
        return resources, errors


@register
class KmsKey(Collector):
    resource_type = "kms_key"
    description = "KMS master encryption keys: protection mode, algorithm, rotation."
    search_type = "key"
    attributes = {
        "protection_mode": "HSM | SOFTWARE | EXTERNAL", "algorithm": "AES | RSA | ECDSA", "length": "key length",
        "vault_id": "vault OCID", "current_key_version": "version OCID",
        "is_auto_rotation_enabled": "automatic rotation configured (null if the SDK/service does not report it)",
        "auto_rotation_period_in_days": "rotation interval",
        "is_primary": "the key's primary copy (false for a replica in another region)",
        "current_key_version_age_days": "days since the current key version was created",
    }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.vault_errors = {}
        self.verified_lists = set()
        self.unverified = set()

    def preserve_ids(self, prior):
        return super().preserve_ids(prior) | self.unverified

    def _vaults(self):
        def load():
            search = self.client(oci.resource_search.ResourceSearchClient)
            kv = self.client(oci.key_management.KmsVaultClient)
            compartments = {i.compartment_id for i in list_all(
                search.search_resources,
                oci.resource_search.models.StructuredSearchDetails(type="Structured", query="query vault resources"),
                limit=1000)}
            # Search can retain stale vault IDs. The vault service returns its live metadata.
            vaults = [vault for cid in sorted(compartments) for vault in list_all(kv.list_vaults, cid)]
            # A previous key may belong to the last vault in a compartment absent from Search.
            known = {r["vault_id"] for r in self.previous if r.get("vault_id")}
            for rid in sorted(known - {v.id for v in vaults}):
                vault, error = self.resource_result(None, rid, lambda: kv.get_vault(rid).data)
                if error:
                    self.vault_errors[rid] = error
                elif vault.id == rid:
                    vaults.append(vault)
            return vaults
        return self.cached("vaults", load)

    supports_get_one = True

    def _build(self, d, version_created=None) -> dict:
        rot = g(d, "auto_key_rotation_details")
        return self.make(
            d.id, d.display_name, d.compartment_id, d.lifecycle_state, d.time_created, d,
            protection_mode=d.protection_mode, algorithm=g(d.key_shape, "algorithm"),
            length=g(d.key_shape, "length"), vault_id=d.vault_id,
            current_key_version=d.current_key_version,
            is_auto_rotation_enabled=g(d, "is_auto_rotation_enabled"),
            auto_rotation_period_in_days=g(rot, "rotation_interval_in_days"),
            is_primary=g(d, "is_primary", default=True),
            current_key_version_age_days=age_days(version_created))

    def _detail(self, mgmt, key_id):
        d = mgmt.get_key(key_id).data
        created = None
        if d.lifecycle_state not in IGNORED_STATES and d.current_key_version:
            created = g(mgmt.get_key_version(key_id, d.current_key_version).data, "time_created")
        return self._build(d, created)

    def _available_vaults(self):
        for vault in self._vaults():
            if vault.lifecycle_state in IGNORED_STATES:
                with self._lock:
                    self.vault_deletions[vault.id] = deletion_metadata(vault)
            elif vault.management_endpoint:
                yield vault
            else:
                with self._lock:
                    self.vault_errors[vault.id] = {"resource_id": vault.id,
                                                   "error": "Vault has no management endpoint"}

    def _mgmt(self, endpoint: str):
        return self.client(oci.key_management.KmsManagementClient, service_endpoint=endpoint)

    def list_in_compartment(self, comp):
        resources = []
        for vault in self._available_vaults():
            mgmt = self._mgmt(vault.management_endpoint)
            resources.extend(self._detail(mgmt, key.id) for key in list_all(mgmt.list_keys, comp.id)
                             if not self.skip_deletion(key))
        return resources

    def collect_compartment(self, comp):
        resources, errors = [], []
        for vault in self._available_vaults():
            mgmt = self._mgmt(vault.management_endpoint)
            keys, error = self.resource_result(comp.id, vault.id, lambda: list_all(mgmt.list_keys, comp.id))
            if error:
                errors.append({**error, "operation": "list_keys", "incomplete_compartment": True, "vault_name": vault.display_name})
                continue
            with self._lock:
                self.verified_lists.add((comp.id, vault.id))
            for key in keys:
                if self.skip_deletion(key):
                    continue
                resource, error = self.resource_result(comp.id, key.id, lambda: self._detail(mgmt, key.id))
                (errors if error else resources).append(error or resource)
        for rid in {r["vault_id"] for r in self.previous if r.get("compartment_id") == comp.id and r.get("vault_id")}:
            if rid in self.vault_errors:
                errors.append({**self.vault_errors[rid], "compartment_id": comp.id, "incomplete_compartment": True})
        return resources, errors

    def get_one(self, rid: str):
        """Keys live behind their vault's management endpoint. The key OCID embeds the vault's
        endpoint prefix, which narrows the search to one vault; otherwise every vault is tried."""
        parts = rid.split(".")
        prefix = parts[4].lower() if len(parts) > 5 else ""
        vaults = list(self._available_vaults())
        likely = [v for v in vaults if prefix and prefix in v.management_endpoint.lower()]
        for v in likely or vaults:
            try:
                mgmt = self._mgmt(v.management_endpoint)
                d = mgmt.get_key(rid).data
            except oci.exceptions.ServiceError as e:
                if e.status == 404:
                    continue
                raise
            return None if self.skip_deletion(d) else self._detail(mgmt, rid)
        # Missing keys and inaccessible endpoints are indistinguishable on a point lookup.
        with self._lock:
            self.unverified.add(rid)
        return None


@register
class VaultSecret(Collector):
    resource_type = "vault_secret"
    description = "Vault secrets (metadata only; secret contents are never read)."
    search_type = "vaultsecret"
    attributes = {"vault_id": "vault OCID", "key_id": "master key OCID",
                  "time_of_expiry": "current version expiry in ISO format, may be null", "rotation_status": "rotation state",
                  "next_rotation_time": "ISO, may be null", "is_auto_generation_enabled": "auto generation"}

    def list_in_compartment(self, comp):
        vc = self.client(oci.vault.VaultsClient)
        return [self.make(s.id, s.secret_name, s.compartment_id, s.lifecycle_state, s.time_created, s,
                          vault_id=s.vault_id, key_id=s.key_id, time_of_expiry=iso(g(s, "time_of_current_version_expiry")),
                          rotation_status=g(s, "rotation_status"),
                          next_rotation_time=iso(g(s, "next_rotation_time")),
                          is_auto_generation_enabled=g(s, "is_auto_generation_enabled"))
                for s in list_all(vc.list_secrets, comp.id)]


@register
class CloudGuard(Collector):
    resource_type = "cloud_guard"
    description = "Cloud Guard tenancy configuration (one record per tenancy)."
    tenancy_level = True
    global_service = True
    attributes = {"status": "ENABLED | DISABLED", "reporting_region": "Cloud Guard reporting region",
                  "self_manage_resources": "self-manage resources",
                  "root_target_id": "target covering the root compartment, if any",
                  "root_detectors": "detectors on the root target, e.g. IAAS_CONFIGURATION_DETECTOR",
                  "root_has_responder_recipe": "the root target has a responder recipe"}

    supports_get_one = True

    def list_in_compartment(self, comp):
        cg = self.ctx.client(oci.cloud_guard.CloudGuardClient, self.ctx.home_region)
        c = cg.get_configuration(self.ctx.tenancy_id).data
        target = self._root_target(cg) if c.status == "ENABLED" else None
        return [self.make(self.ctx.tenancy_id, "Cloud Guard", self.ctx.tenancy_id, "ACTIVE", None, None,
                          status=c.status, reporting_region=c.reporting_region,
                          self_manage_resources=bool(c.self_manage_resources),
                          root_target_id=g(target, "id"),
                          root_detectors=sorted({r.detector for r in g(target, "target_detector_recipes", default=[])
                                                 if r.detector}),
                          root_has_responder_recipe=bool(g(target, "target_responder_recipes")))]

    def _root_target(self, cg):
        tenancy = self.ctx.tenancy_id
        for summary in list_all(cg.list_targets, tenancy, lifecycle_state="ACTIVE"):
            if summary.target_resource_id == tenancy:
                return cg.get_target(summary.id).data
        return None

    def get_one(self, rid: str):
        """One record per tenancy; the event carries the tenancy OCID."""
        return (self.list_in_compartment(None) or [None])[0] if rid == self.ctx.tenancy_id else None
