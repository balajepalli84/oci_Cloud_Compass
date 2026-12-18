"""Collector base class, registry and shared helpers.

A collector lists one OCI resource type in one region and returns *normalized* dicts
(plain JSON types only) that rules are evaluated against. To add a resource type:
subclass Collector, set resource_type, implement list_in_compartment(), decorate with
@register, and import the module in collectors/__init__.py.
"""
from __future__ import annotations

import logging
import traceback
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Any, Iterable

import oci

log = logging.getLogger("guard.collect")

REGISTRY: dict[str, type["Collector"]] = {}
TERMINAL_STATES = {"TERMINATED", "DELETED"}
IGNORED_STATES = TERMINAL_STATES | {"TERMINATING", "DELETING", "PENDING_DELETION",
                                    "SCHEDULING_DELETION", "CANCELLING_DELETION", "FAILED_DELETION"}


def deletion_metadata(obj):
    """Only retain lifecycle evidence, never credentials or resource contents."""
    data = {"id": obj.id, "compartment_id": g(obj, "compartment_id"), "lifecycle_state": obj.lifecycle_state}
    if g(obj, "time_of_deletion"):
        data["time_of_deletion"] = iso(obj.time_of_deletion)
    return data


def error_details(exc):
    """Keep OCI correlation fields or bounded Python frames, without local variables."""
    details = {"exception_type": type(exc).__name__}
    for source, key in (("code", "code"), ("status", "http_status"), ("operation_name", "operation"),
                        ("request_id", "request_id"), ("message", "service_message")):
        value = getattr(exc, source, None)
        if value:
            details[key] = str(value)[:600]
    if not isinstance(exc, oci.exceptions.ServiceError):
        frames = traceback.extract_tb(exc.__traceback__)[-8:]
        details["trace"] = "\n".join(f"{frame.filename}:{frame.lineno} in {frame.name}" for frame in frames)[-1400:]
    return details


def register(cls):
    REGISTRY[cls.resource_type] = cls
    return cls


def g(obj: Any, *names: str, default=None):
    """Null-safe getattr chain: g(i, 'launch_options', 'boot_volume_type')."""
    cur = obj
    for n in names:
        if cur is None:
            return default
        cur = getattr(cur, n, None)
    return default if cur is None else cur


def iso(v: Any):
    return v.isoformat() if isinstance(v, datetime) else v


def age_days(when: Any) -> int | None:
    """Whole days since a datetime (None stays None)."""
    if not isinstance(when, datetime):
        return None
    now = datetime.now(when.tzinfo) if when.tzinfo else datetime.utcnow()
    return int((now - when).total_seconds() // 86400)


def not_found(exc: Exception) -> bool:
    return isinstance(exc, oci.exceptions.ServiceError) and exc.status == 404


def list_all(fn, *args, **kwargs) -> list:
    """Paginate any OCI list call whose data is a list or a collection with .items."""
    out, page = [], None
    while True:
        resp = fn(*args, page=page, **kwargs) if page else fn(*args, **kwargs)
        data = resp.data
        out.extend(data if isinstance(data, list) else (getattr(data, "items", None) or []))
        page = resp.next_page
        if not page:
            return out


def plain_tags(obj) -> tuple[dict, dict]:
    ft = dict(g(obj, "freeform_tags", default={}) or {})
    dt = {ns: dict(v) for ns, v in (g(obj, "defined_tags", default={}) or {}).items()}
    return ft, dt


class Collector:
    resource_type = ""
    description = ""
    search_type: str | None = None       # OCI Search resource type, used to prune empty compartments
    tenancy_level = False                # True: single call against the tenancy (users, Cloud Guard)
    global_service = False               # True: only meaningful in the home region (IAM)
    attributes: dict[str, str] = {}
    max_threads = 8

    def __init__(self, ctx, region: str, tree, prune: bool = True):
        self.ctx, self.region, self.tree, self.prune_enabled = ctx, region, tree, prune
        self._cache: dict = {}
        self._lock = threading.Lock()
        self.previous = ()
        self.deletions = {}
        self.vault_deletions = {}

    def skip_deletion(self, obj):
        """Remember OCI evidence before collectors skip expensive or unavailable detail calls."""
        if isinstance(obj, dict):
            if obj.get("lifecycle_state") not in IGNORED_STATES:
                return False
            data = {k: obj[k] for k in ("id", "compartment_id", "lifecycle_state", "time_of_deletion") if k in obj}
        else:
            if obj.lifecycle_state not in IGNORED_STATES:
                return False
            data = deletion_metadata(obj)
        with self._lock:
            self.deletions[(data["compartment_id"], data["id"])] = data
        return True

    def preserve_ids(self, prior):
        """A scheduled deletion must not create a DELETED change record."""
        held = {rid for (_, rid), d in self.deletions.items() if d["lifecycle_state"] not in TERMINAL_STATES}
        if self.vault_deletions:
            for state in prior.values():
                for rid, prev in (state or {}).get("items", {}).items():
                    if prev["item"].get("vault_id") in self.vault_deletions:
                        held.add(rid)
        return held

    # ---- helpers -------------------------------------------------------
    def client(self, cls, **kw):
        return self.ctx.client(cls, self.region, **kw)

    def cached(self, key, fn):
        # A compartment fan-out shares one lookup per collector, including failures.
        # Keep failures local to this job and preserve each affected scope.
        with self._lock:
            pending = self._cache.get(key)
            if pending is None:
                pending = self._cache[key] = Future()
                owner = True
            else:
                owner = False
        if owner:
            try:
                pending.set_result(fn())
            except BaseException as exc:
                pending.set_exception(exc)
        return pending.result()

    def make(self, rid: str, name: str, compartment_id: str, state: str | None = None,
             created: Any = None, tags_from: Any = None, **attrs) -> dict:
        ft, dt = plain_tags(tags_from)
        if state in IGNORED_STATES and g(tags_from, "time_of_deletion"):
            attrs["time_of_deletion"] = iso(tags_from.time_of_deletion)
        comp = self.tree.by_id.get(compartment_id)
        return {
            "id": rid, "name": name, "resource_type": self.resource_type, "region": self.region,
            "compartment_id": compartment_id,
            "compartment_path": comp.path if comp else None,
            "lifecycle_state": state, "time_created": iso(created),
            "freeform_tags": ft, "defined_tags": dt, **attrs,
        }

    def subnet_info(self, subnet_id: str | None) -> dict | None:
        """Cached subnet facts: name, public/private, and whether its route table reaches an IGW."""
        if not subnet_id:
            return None

        def load():
            vn = self.client(oci.core.VirtualNetworkClient)
            s = vn.get_subnet(subnet_id).data
            igw = None
            try:
                rt = vn.get_route_table(s.route_table_id).data
                igw = any((r.network_entity_id or "").startswith("ocid1.internetgateway")
                          for r in rt.route_rules or [])
            except oci.exceptions.ServiceError:
                pass
            return {"id": s.id, "name": s.display_name, "cidr_block": s.cidr_block,
                    "vcn_id": s.vcn_id, "is_public": not s.prohibit_public_ip_on_vnic,
                    "routes_to_internet_gateway": igw}
        try:
            return self.cached(("subnet", subnet_id), load)
        except oci.exceptions.ServiceError as e:
            log.warning("subnet lookup failed %s: %s", subnet_id, e.code)
            return {"id": subnet_id, "name": None, "cidr_block": None, "vcn_id": None,
                    "is_public": None, "routes_to_internet_gateway": None}

    def availability_domains(self) -> list[str]:
        return self.cached("ads", lambda: [
            a.name for a in self.client(oci.identity.IdentityClient)
            .list_availability_domains(self.ctx.tenancy_id).data])

    # ---- to implement --------------------------------------------------
    def list_in_compartment(self, comp) -> Iterable[dict]:
        raise NotImplementedError

    # Optional: fetch ONE resource by OCID (used by the real-time event path). Return None when the
    # resource is gone or in a deleted state. Collectors without it are refreshed with a full listing.
    supports_get_one = False

    def get_one(self, rid: str) -> dict | None:
        raise NotImplementedError

    # ---- engine --------------------------------------------------------
    def collect_compartment(self, comp):
        return self.list_in_compartment(comp), []

    @staticmethod
    def resource_result(compartment_id, resource_id, read, *, resource_name=None):
        try:
            return read(), None
        except oci.exceptions.ServiceError as error:
            return None, {"compartment_id": compartment_id, "resource_id": resource_id,
                          **({"resource_name": resource_name} if resource_name else {}),
                          **error_details(error),
                          "error": f"{error.code}: {str(error)[:400]}"}

    def prune(self, ids: list[str]) -> list[str]:
        if not (self.search_type and self.prune_enabled) or self.tenancy_level:
            return ids
        try:
            search = self.client(oci.resource_search.ResourceSearchClient)
            found: set[str] = set()
            for it in list_all(
                    search.search_resources,
                    oci.resource_search.models.StructuredSearchDetails(
                        type="Structured", query=f"query {self.search_type} resources"),
                    limit=1000):
                found.add(it.compartment_id)
            return [i for i in ids if i in found]
        except Exception as e:  # noqa: BLE001 - search is an optimisation only; fall back to a full scan
            log.warning("search prune failed for %s in %s (%s); scanning all compartments",
                        self.resource_type, self.region, e)
            return ids

    def collect(self, compartment_ids: Iterable[str], deadline: float | None = None,
                extra_ids: Iterable[str] = ()) -> tuple[list[dict], list[dict]]:
        """Return resources and errors. Report the affected resource when it can be identified.

        extra_ids are always scanned even if Search says they are empty (compartments that held
        resources last time, so deletions are noticed)."""
        self.deletions.clear()
        self.vault_deletions.clear()
        wanted = sorted(compartment_ids)
        if self.tenancy_level:
            ids = [self.ctx.tenancy_id]
        else:
            ids = sorted(set(self.prune(wanted)) | (set(extra_ids) & set(wanted)))
        resources: list[dict] = []
        errors: list[dict] = []

        def work(cid: str):
            if deadline and time.time() > deadline:
                raise TimeoutError("time budget exhausted before this compartment was scanned")
            return self.collect_compartment(self.tree.get(cid))

        with ThreadPoolExecutor(max_workers=self.max_threads) as ex:
            futs = {ex.submit(work, cid): cid for cid in ids}
            for f in as_completed(futs):
                try:
                    collected, failed = f.result()
                    resources.extend(r for r in collected if not self.skip_deletion(r))
                    errors.extend(failed)
                except Exception as e:  # noqa: BLE001
                    code = getattr(e, "code", None) or type(e).__name__
                    errors.append({"compartment_id": futs[f], **error_details(e), "error": f"{code}: {str(e)[:300]}"})
        return resources, errors

    def pmap(self, fn, items: list) -> list:
        with ThreadPoolExecutor(max_workers=self.max_threads) as ex:
            return list(ex.map(fn, items))


def port_range(opts: Any) -> tuple[int, int]:
    """(min, max) destination ports from tcp/udp options, defaulting to every port."""
    rng = g(opts, "destination_port_range")
    return (rng.min, rng.max) if rng else (0, 65535)


PROTOCOL_NAMES = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6", "all": "all"}
PUBLIC_CIDRS = {"0.0.0.0/0", "::/0"}
