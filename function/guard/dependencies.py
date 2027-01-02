"""Read-only resource dependencies. One region and one compartment per request."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import oci

from .compartments import CompartmentTree

# Project only explicit relationships. A subnet membership does not imply reachability.
SOURCES = [
    ("network", "list_vcns", "VCN", ()),
    ("network", "list_subnets", "Subnet", ("vcn_id", "route_table_id", "security_list_ids")),
    ("network", "list_security_lists", "Security list", ("vcn_id",)),
    ("network", "list_route_tables", "Route table", ("vcn_id",)),
    ("network", "list_network_security_groups", "Network security group", ("vcn_id",)),
    ("compute", "list_instances", "Compute", ()),
    ("block", "list_volumes", "Block volume", ("kms_key_id",)),
    ("lb", "list_load_balancers", "Load balancer", ("subnet_ids", "network_security_group_ids")),
    ("block", "list_boot_volumes", "Boot volume", ("kms_key_id",)),
    ("compute", "list_volume_attachments", "Volume attachments", ()),
    ("compute", "list_vnic_attachments", "VNIC attachments", ()),
]


def _read(source, clients, scope, **filters):
    key, method, label, _ = source
    rows = []
    kwargs = {"compartment_id": scope, "limit": 100, **filters}
    try:
        for _ in range(3):
            response = getattr(clients[key], method)(**kwargs)
            rows.extend(response.data)
            if not response.next_page:
                return rows, None
            kwargs["page"] = response.next_page
        return rows, f"{label} limited to the first {len(rows)} entries."
    except oci.exceptions.ServiceError as exc:
        return rows, f"{label} incomplete (OCI {exc.status})."
    except (oci.exceptions.RequestException, TimeoutError):
        return rows, f"{label} request timed out."


def _project(rows):
    nodes = {}
    for _, method, label, fields in SOURCES:
        if method.endswith("_attachments"):
            continue
        for item in rows.get(method, []):
            if getattr(item, "lifecycle_state", "") in ("TERMINATED", "DELETED"):
                continue
            refs = []
            for attr in fields:
                value = getattr(item, attr, None)
                if value:
                    refs.extend(value if isinstance(value, list) else [value])
            nodes[item.id] = dict(id=item.id, name=item.display_name or item.id, type=label, uses=refs)
    for method, field, label in [
        ("list_volume_attachments", "volume_id", "Block volume"),
        ("list_boot_volume_attachments", "boot_volume_id", "Boot volume"),
        ("list_vnic_attachments", "vnic_id", "VNIC"),
    ]:
        for edge in rows.get(method, []):
            instance = nodes.get(edge.instance_id)
            if edge.lifecycle_state != "ATTACHED" or not instance:
                continue
            target = getattr(edge, field, None)
            subnet = getattr(edge, "subnet_id", None)
            if subnet:
                instance["uses"].append(subnet)
            if target:
                instance["uses"].append(target)
                name = getattr(edge, "display_name", None) or f"{label} …{target[-10:]}"
                nodes.setdefault(target, dict(id=target, name=name, type=label,
                                              uses=[subnet] if subnet else []))
    for node in list(nodes.values()):
        node["uses"] = list(dict.fromkeys(node["uses"]))
        for rid in node["uses"]:
            nodes.setdefault(rid, dict(id=rid, name="…"+rid[-12:], type="Referenced resource", uses=[]))
    return dict(nodes=list(nodes.values()))


def _summary(ctx, region, scope):
    clients = {key: ctx.client(cls, region) for key, cls in [
        ("compute", oci.core.ComputeClient),
        ("block", oci.core.BlockstorageClient), ("network", oci.core.VirtualNetworkClient),
        ("lb", oci.load_balancer.LoadBalancerClient)]}
    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(lambda s: _read(s, clients, scope), SOURCES))
        rows = {src[1]: result[0] for src, result in zip(SOURCES, results)}
        domains = {vm.availability_domain for vm in rows["list_instances"]
                   if vm.lifecycle_state != "TERMINATED" and vm.availability_domain}
        boot = ("compute", "list_boot_volume_attachments", "Boot attachments", ())
        jobs = [pool.submit(_read, boot, clients, scope, availability_domain=ad) for ad in domains]
        for job in jobs:
            attachments, warning = job.result()
            rows.setdefault(boot[1], []).extend(attachments)
            if warning:
                results.append(([], warning))
    data = _project(rows)
    return {**data, "warnings": [w for _, w in results if w], "at": datetime.now(timezone.utc).isoformat()}


# Only project known configuration fields. Never return an unfiltered snapshot.
DISPLAY_FIELDS = ("lifecycle_state", "time_created", "availability_domain", "fault_domain",
                  "shape", "size_in_gbs", "cidr_block", "is_private", "is_enabled", "vcn_id",
                  "subnet_id", "subnet_ids", "security_list_ids", "nsg_ids", "network_security_group_ids",
                  "route_table_id", "kms_key_id", "vault_id", "volume_id", "boot_volume_id",
                  "volume_ids", "image_id", "is_boot_volume_auto_tune_enabled", "db_system_id")
REFERENCE_FIELDS = tuple(k for k in DISPLAY_FIELDS if k.endswith(("_id", "_ids")))


def _fields(row):
    config = row.get("config")
    if not isinstance(config, dict):
        return {}
    return {k: config[k] for k in DISPLAY_FIELDS if k in config and config[k] is not None
            and (isinstance(config[k], (str, int, float, bool)) or
                 isinstance(config[k], list) and all(isinstance(v, str) for v in config[k]))}


def _business_tags(row):
    config = row.get("config") or {}
    tags = config.get("freeform_tags") if isinstance(config, dict) else None
    allowed = {"application", "environment", "owner", "criticality", "classification"}
    return {k.lower(): v.strip()[:120] for k, v in tags.items()
            if isinstance(k, str) and k.lower() in allowed and isinstance(v, str) and v.strip()} if isinstance(tags, dict) else {}


def resource_snapshot(reader, params):
    rid = params.get("id", "")
    if not rid.startswith("ocid1.") or len(rid) > 512:
        return 400, {"error": "Invalid resource identifier."}
    row = reader.repos.resources.get(reader.tid, rid) if reader else None
    if not row:
        return 200, {"fields": {}}
    return 200, {"fields": _fields(row), "business": _business_tags(row), "lastSeen": row.get("last_seen"),
                 "deleted": row.get("deleted_at"), "lifecycle": row.get("lifecycle"),
                 "service": row.get("service"), "compartment": row.get("compartment_path")}


def _saved(reader, region, scope):
    from .db.keys import short
    nodes, cursor = {}, None
    for _ in range(5):
        rows, cursor = reader.repos.resources.list(reader.tid, "compartment", short(scope), region=region, cursor=cursor, limit=200)
        for row in rows:
            if row.get("region") != region or row.get("compartment_id") != scope or row.get("deleted_at"):
                continue
            if not row.get("config") or row.get("lifecycle") in ("TERMINATED", "DELETED"):
                continue
            rid, fields = row["ocid"], _fields(row)
            refs = []
            for key in REFERENCE_FIELDS:
                values = fields.get(key, [])
                for value in values if isinstance(values, list) else [values]:
                    if isinstance(value, str) and value.startswith("ocid1.") and value != rid:
                        refs.append(value)
            nodes[rid] = dict(id=rid, name=row.get("name") or rid, type=row.get("rtype") or "Resource",
                              uses=sorted(set(refs)), seen=row.get("last_seen"))
        if not cursor:
            break
    for node in list(nodes.values()):
        for rid in node["uses"]:
            nodes.setdefault(rid, dict(id=rid, name="…"+rid[-12:], type="Referenced resource", uses=[]))
    return list(nodes.values()), bool(cursor)


def _combine(data, reader, region, scope):
    warnings = data["warnings"]
    denied = [w for w in warnings if w.endswith(("(OCI 404).", "(OCI 403)."))]
    if not denied:
        return data
    data["warnings"] = [w for w in warnings if w not in denied]
    message = f"Live inventory unavailable for {len(denied)} inventory requests. Check Admin access and compartment scope."
    data["warnings"].insert(0, message)
    if len(denied) == len(SOURCES) and not data["nodes"]:
        data["source"] = "unavailable"
        if reader:
            try:
                nodes, partial = _saved(reader, region, scope)
            except Exception:
                import logging
                logging.getLogger(__name__).exception("Saved dependency inventory unavailable")
                nodes, partial = [], False
            if nodes:
                data.update(nodes=nodes, source="saved")
                data["warnings"][0] += " Showing saved scan relationships, which may have changed."
                if partial:
                    data["warnings"].append("Saved inventory limited to the first 1,000 regional compartment records.")
    return data



def _public_rules(rules):
    """Reuse the Audit detector's CIDR and port semantics, without returning raw OCI objects."""
    from .network_exposure import coverage, merged
    normalized = []
    for rule in rules or []:
        row = dict(source=rule.source, sourceType=rule.source_type or "CIDR_BLOCK",
                   protocol=rule.protocol, direction=getattr(rule, "direction", "INGRESS"))
        for proto in ("tcp", "udp"):
            ports = getattr(getattr(rule, proto + "_options", None), "destination_port_range", None)
            if ports:
                row[proto + "Options"] = {"destinationPortRange": {"min": ports.min, "max": ports.max}}
        normalized.append(row)
    out = []
    for (source, proto), spans in coverage(normalized).items():
        label = {"6": "TCP", "17": "UDP", "all": "All protocols", "1": "ICMP", "58": "ICMPv6"}.get(proto, "IP " + proto)
        for low, high in merged(spans):
            port = str(low) if low == high else f"{low}–{high}"
            out.append({"source": source, "traffic": f"{label} {port}" if proto in ("6", "17") else label})
    return out


def _group_edges(client, group_id):
    edges, warnings = [], []
    for operation in ("list_network_security_group_security_rules", "list_network_security_group_vnics"):
        rows, page = [], None
        try:
            for _ in range(3):
                res = getattr(client, operation)(group_id, limit=100, **({"page": page} if page else {}))
                rows.extend(res.data)
                page = res.next_page
                if not page:
                    break
            if page:
                warnings.append("NSG membership or rule results truncated.")
        except (oci.exceptions.ServiceError, oci.exceptions.RequestException, TimeoutError):
            warnings.append("Some NSG rules or memberships were unavailable.")
        edges.append(rows)
    return group_id, _public_rules(edges[0]), [v.vnic_id for v in edges[1]], warnings


def _exposure(ctx, region, scope):
    clients = {key: ctx.client(cls, region) for key, cls in [
        ("compute", oci.core.ComputeClient), ("network", oci.core.VirtualNetworkClient),
        ("lb", oci.load_balancer.LoadBalancerClient)]}
    sources = [s for s in SOURCES if s[1] in {
        "list_vcns", "list_subnets", "list_security_lists", "list_network_security_groups",
        "list_instances", "list_vnic_attachments", "list_load_balancers"}]
    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(lambda s: _read(s, clients, scope), sources))
        rows = {s[1]: r[0] for s, r in zip(sources, results)}
        warnings = [w for _, w in results if w]
        nodes = {n["id"]: n for n in _project(rows)["nodes"]}
        for item in rows["list_security_lists"]:
            if item.id in nodes:
                nodes[item.id]["publicIngress"] = _public_rules(item.ingress_security_rules)
        groups = [g.id for g in rows["list_network_security_groups"] if g.id in nodes]
        if len(groups) > 20:
            warnings.append("NSG rule and interface discovery limited to the first 20 groups.")
        for gid, rules, members, issues in pool.map(lambda g: _group_edges(clients["network"], g), groups[:20]):
            warnings.extend(issues)
            nodes[gid]["publicIngress"] = rules
            for vid in members:
                if vid and vid not in nodes:
                    nodes[vid] = dict(id=vid, type="Referenced resource", name="…" + vid[-12:], uses=[])
                if vid and gid not in nodes[vid]["uses"]:
                    nodes[vid]["uses"].append(gid)
    return {"nodes": list(nodes.values()), "warnings": sorted(set(warnings)),
            "at": datetime.now(timezone.utc).isoformat()}


def _tree_page(ctx, tree, region, scope, offset):
    """Read bounded batches so a slow child cannot hide previously loaded paths."""
    scopes = [scope] + sorted(tree.subtree(scope) - {scope})
    if not offset.isdecimal() or len(offset) > 8 or int(offset) >= len(scopes):
        return 400, {"error": "Inventory changed. Refresh to restart."}
    start = int(offset)
    batch = scopes[start:start + 4]

    def collect(cid):
        try:
            data = _exposure(ctx, region, cid)
        except (oci.exceptions.RequestException, oci.exceptions.ServiceError, TimeoutError):
            data = {"nodes": [], "warnings": ["Inventory unavailable."]}
        for n in data["nodes"]:
            if n["type"] != "Referenced resource":
                n["compartment"] = cid
        return data

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(collect, batch))
    end = start + len(batch)
    return 200, {"total": len(scopes), "done": end, "next": end if end < len(scopes) else None,
                 "at": datetime.now(timezone.utc).isoformat(),
                 "nodes": [n for result in results for n in result["nodes"]],
                 "warnings": [f"{tree.by_id[cid].path} · {warning}" for cid, result in zip(batch, results)
                              for warning in result["warnings"]]}


# Short-lived response cache for already-authorized inventory reads. No disk copies.
from collections import OrderedDict
from threading import Lock
from time import monotonic
import json

_inventory_lock = Lock()
_inventory_pages = OrderedDict()
_PAGE_TTL = 120
_CACHE_BYTES = 16 * 1024 * 1024
_RESPONSE_BYTES = 1024 * 1024


def _inventory_response(ctx, tree, region, scope, params, principal):
    offset = params.get("offset", "0")
    if not principal or principal.startswith("unknown ") or not offset.isdecimal() or len(offset) > 8:
        return _tree_page(ctx, tree, region, scope, offset)
    start = int(offset)
    scopes = [scope] + sorted(tree.subtree(scope) - {scope})
    if start >= len(scopes) or start % 4:
        return _tree_page(ctx, tree, region, scope, offset)
    # Invalidate after compartment membership or path changes, even within the TTL.
    import hashlib
    fingerprint = hashlib.sha256(json.dumps([(cid, tree.by_id[cid].path) for cid in scopes]).encode()).digest()
    prefix = (principal, tree.root_id, region, scope, fingerprint)
    now = monotonic()
    pages = []
    used = 0
    with _inventory_lock:
        for key in list(_inventory_pages):
            if now - _inventory_pages[key][0] >= _PAGE_TTL:
                del _inventory_pages[key]
        if params.get("reuse") == "1":
            for cursor in range(start, len(scopes), 4):
                hit = _inventory_pages.get((prefix, cursor))
                if not hit or used + len(hit[1]) > _RESPONSE_BYTES:
                    break
                used += len(hit[1])
                pages.append(hit)
    if pages:
        batches = [json.loads(raw) for _, raw in pages]
        return 200, {**batches[-1], "cached": True,
                     "ageMs": int(1000 * (now - min(t for t, _ in pages))),
                     "nodes": [dict(node, inventoryAt=b["at"]) for b in batches for node in b["nodes"]]}
    status, data = _tree_page(ctx, tree, region, scope, offset)
    if status == 200:
        raw = json.dumps(data, separators=(",", ":"), default=str).encode()
        with _inventory_lock:
            key = (prefix, start)
            _inventory_pages.pop(key, None)
            if not data.get("warnings") and len(raw) <= _RESPONSE_BYTES:
                _inventory_pages[key] = (monotonic(), raw)
                size = sum(len(v[1]) for v in _inventory_pages.values())
                while size > _CACHE_BYTES or len(_inventory_pages) > 256:
                    size -= len(_inventory_pages.popitem(last=False)[1][1])
    return status, data


def dependencies(ctx, params, reader=None, principal=None):
    if params.get("exposure") == "scopes":
        tree = CompartmentTree.load(ctx)
        return 200, {"regions": sorted(ctx.subscribed_regions()), "home": ctx.home_region,
                     "root": tree.root_id, "scopes": [{"id": c.id, "path": c.path, "parent": c.parent_id} for c in tree.by_id.values()]}
    region = params.get("region")
    if region not in ctx.subscribed_regions():
        return 400, {"error": "Select a subscribed region."}
    tree = CompartmentTree.load(ctx)
    scope = params.get("scope") or next((c.id for c in tree.by_id.values() if c.path == params.get("path")), None)
    if scope not in tree.by_id:
        return 400, {"error": "Unable to identify the compartment for this resource."}
    if params.get("exposure") == "tree":
        return _inventory_response(ctx, tree, region, scope, params, principal)
    if params.get("exposure") == "1":
        return 200, _exposure(ctx, region, scope)
    return 200, _combine(_summary(ctx, region, scope), reader, region, scope)
