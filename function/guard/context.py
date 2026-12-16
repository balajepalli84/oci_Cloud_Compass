"""OCI authentication and client factory.

In OCI Functions the resource principal is used. For local runs set OCI_AUTH=config
(optionally OCI_PROFILE) to use ~/.oci/config, including session-token profiles.
"""
from __future__ import annotations

import logging
import os
import threading

import oci


POOL_SIZE = int(os.environ.get("HTTP_POOL_SIZE", "64"))


def widen_pool(client, size: int = POOL_SIZE):
    """requests keeps 10 connections per host by default; the scan's worker threads need more, and a full pool
    logs 'Connection pool is full, discarding connection' and re-opens TLS connections. Resize in place."""
    try:
        for adapter in client.base_client.session.adapters.values():
            adapter.init_poolmanager(adapter._pool_connections, size, block=adapter._pool_block)
    except Exception:  # noqa: BLE001 - a cosmetic optimisation must never break a client
        pass
    return client


class OciContext:
    def __init__(self, config: dict, signer, tenancy_id: str, default_region: str):
        self.config = config
        self.signer = signer
        self.tenancy_id = tenancy_id
        self.default_region = default_region
        self._clients: dict = {}
        self._lock = threading.Lock()
        self._home_region: str | None = None

    @classmethod
    def from_env(cls) -> "OciContext":
        if os.environ.get("OCI_AUTH", "resource_principal") == "config":
            return cls.from_config_file(os.environ.get("OCI_PROFILE", "DEFAULT"))
        signer = oci.auth.signers.get_resource_principals_signer()
        return cls({}, signer, signer.tenancy_id, signer.region)

    @classmethod
    def from_config_file(cls, profile: str = "DEFAULT", region: str | None = None) -> "OciContext":
        cfg = oci.config.from_file(profile_name=profile)
        if cfg.get("security_token_file"):
            with open(os.path.expanduser(cfg["security_token_file"])) as fh:
                token = fh.read().strip()
            key = oci.signer.load_private_key_from_file(
                os.path.expanduser(cfg["key_file"]), cfg.get("pass_phrase"))
            signer = oci.auth.signers.SecurityTokenSigner(token, key)
        else:
            signer = oci.signer.Signer(
                cfg["tenancy"], cfg["user"], cfg["fingerprint"], cfg["key_file"],
                pass_phrase=cfg.get("pass_phrase"))
        return cls(cfg, signer, cfg["tenancy"], region or cfg["region"])

    def client(self, cls, region: str | None = None, **kwargs):
        region = region or self.default_region
        key = (cls, region, kwargs.get("service_endpoint"))
        with self._lock:
            if key not in self._clients:
                cfg = dict(self.config)
                cfg["region"] = region
                kw = {"retry_strategy": oci.retry.DEFAULT_RETRY_STRATEGY}
                kw.update(kwargs)
                self._clients[key] = widen_pool(cls(cfg, signer=self.signer, **kw))
            return self._clients[key]

    def close_clients(self):
        """Release pooled sockets between jobs on a warm worker, keeping its signer."""
        with self._lock:
            clients, self._clients = self._clients, {}
        for client in clients.values():
            try:
                client.base_client.session.close()
            except Exception:
                logging.getLogger(__name__).warning("Could not close %s session", type(client).__name__)

    @property
    def home_region(self) -> str:
        if self._home_region is None:
            ident = self.client(oci.identity.IdentityClient)
            subs = ident.list_region_subscriptions(self.tenancy_id).data
            self._home_region = next((s.region_name for s in subs if s.is_home_region),
                                     self.default_region)
        return self._home_region

    def subscribed_regions(self) -> list[str]:
        ident = self.client(oci.identity.IdentityClient, self.home_region)
        subs = ident.list_region_subscriptions(self.tenancy_id).data
        return sorted(s.region_name for s in subs if s.status == "READY")
