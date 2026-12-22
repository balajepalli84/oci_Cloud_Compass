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


def resource_snapshot(reader, params):
    rid = params.get("id", "")
    if not rid.startswith("ocid1.") or len(rid) > 512:
        return 400, {"error": "Invalid resource identifier."}
    row = reader.repos.resources.get(reader.tid, rid) if reader else None
    if not row:
        return 200, {"fields": {}}
    return 200, {"fields": _fields(row), "lastSeen": row.get("last_seen"),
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



def dependencies(ctx, params, reader=None):
    region = params.get("region")
    if region not in ctx.subscribed_regions():
        return 400, {"error": "Select a subscribed region."}
    tree = CompartmentTree.load(ctx)
    scope = params.get("scope") or next((c.id for c in tree.by_id.values() if c.path == params.get("path")), None)
    if scope not in tree.by_id:
        return 400, {"error": "Unable to identify the compartment for this resource."}
    return 200, _combine(_summary(ctx, region, scope), reader, region, scope)
