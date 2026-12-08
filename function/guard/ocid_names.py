"""Resolve OCID labels within the current Compass tenancy."""
import logging
import re
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from threading import Lock

import oci

OCID = re.compile(r"ocid1\.[a-z0-9_-]+\.[a-z0-9_-]+\.[a-z0-9_.-]*[a-z0-9]", re.I)
BATCH_SIZE = 20
_cache = OrderedDict()
_lock = Lock()
_log = logging.getLogger(__name__)


def label(id_, name):
    return name.strip() if isinstance(name, str) and name.strip() and name.strip() != id_ and not OCID.fullmatch(name.strip()) else None


def _search(ctx, ids):
    by_region = {}
    regions = {k.lower(): v for k, v in oci.regions.REGIONS_SHORT_NAMES.items()}
    for i in sorted(ids):
        region_key = i.split(".", 4)[3]
        region = regions.get(region_key.lower(), ctx.default_region)
        by_region.setdefault(region, []).append(i)
    names = {}
    for region, batch in list(by_region.items())[:3]:
        try:
            search = ctx.client(oci.resource_search.ResourceSearchClient, region, timeout=(2, 4))
            query = "query all resources where " + " || ".join(f"identifier = '{i}'" for i in batch)
            details = oci.resource_search.models.StructuredSearchDetails(type="Structured", query=query)
            rows = search.search_resources(details, limit=len(batch), retry_strategy=oci.retry.NoneRetryStrategy()).data.items
            names.update({r.identifier: name for r in rows if r.identifier in ids and (name := label(r.identifier, r.display_name))})
        except (oci.exceptions.ServiceError, oci.exceptions.RequestException):
            _log.debug("OCI Resource Search label unavailable in %s", region, exc_info=True)
    return names


def resolve(svc, ids, *, admin=False):
    if not 0 < len(ids) <= BATCH_SIZE or any(not 20 <= len(i) <= 255 or not OCID.fullmatch(i) for i in ids):
        raise ValueError(f"Supply 1 to {BATCH_SIZE} valid OCI resource identifiers.")
    ctx = svc.ctx
    ids = set(ids)
    now = time.monotonic()
    names = {}
    with _lock:
        cached = {i: entry[1] for i in ids
                  if (entry := _cache.get((ctx.tenancy_id, admin, i))) and entry[0] > now}
    names.update({i: name for i, name in cached.items() if name})
    pending = ids - cached.keys()
    if not pending:
        return names

    from .viewer import _compartment_names
    compartments = {i for i in pending if i.startswith("ocid1.compartment.")}
    if compartments:
        names.update({i: value for i, path in _compartment_names(svc).lookup(compartments).items()
                      if path and (value := label(i, path.rstrip("/").rsplit("/", 1)[-1]))})
    if ctx.tenancy_id in pending:
        try:
            client = ctx.client(oci.identity.IdentityClient, ctx.home_region)
            if name := label(ctx.tenancy_id, client.get_tenancy(ctx.tenancy_id, retry_strategy=oci.retry.NoneRetryStrategy()).data.name):
                names[ctx.tenancy_id] = name
        except oci.exceptions.ServiceError:
            _log.debug("Tenancy name is unavailable", exc_info=True)

    identity_ids = {i for i in pending if i.startswith(("ocid1.user.", "ocid1.group.", "ocid1.domain.", "ocid1.domainapp.", "ocid1.policy."))}
    if admin and identity_ids:
        from .privileged_access import profiles
        for p in profiles(svc.store).values():
            refs = [(p["id"], p["name"]), (p.get("domain_id"), p.get("domain"))]
            refs.extend((g.get("policy_id"), g.get("policy_name")) for g in p["grants"])
            for id_, name in refs:
                if id_ in identity_ids and (name := label(id_, name)):
                    names.setdefault(id_, name)

    reader = getattr(svc, "v3_reader", None)
    resources = pending - names.keys()
    if reader and resources:
        def inventory_name(id_):
            try:
                row = reader.repos.resources.get(reader.tid, id_) or {}
                return id_, label(id_, row.get("name"))
            except Exception:
                _log.debug("Inventory label is unavailable", exc_info=True)
                return id_, None
        with ThreadPoolExecutor(max_workers=4) as pool:
            names.update({id_: name for id_, name in pool.map(inventory_name, resources) if name})
    if admin and pending - names.keys():
        names.update(_search(ctx, pending - names.keys()))

    with _lock:
        for i in pending:
            name = names.get(i)
            key = (ctx.tenancy_id, admin, i)
            _cache[key] = (now + (300 if name else 45), name)
            _cache.move_to_end(key)
        while len(_cache) > 4096:
            _cache.popitem(last=False)
    return names
