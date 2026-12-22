"""Admin-only OCI Network Path Analyzer. Analyze configuration without sending packets."""
import re

import oci


def _route(route):
    if not route:
        return {"status": "INDETERMINATE", "steps": []}
    steps = []
    for node in route.nodes or []:
        entity = getattr(node, "entity_id", None) or ""
        kind = entity.split(".")[1] if entity.startswith("ocid1.") else "limited visibility"
        actions = [getattr(getattr(node, attr, None), "action", None) for attr in (
            "next_hop_routing_action", "ingress_security_action", "egress_security_action",
            "zpr_ingress_security_action", "zpr_egress_security_action")]
        steps.append({"kind": kind, "actions": list(dict.fromkeys(a for a in actions if a))})
    return {"status": route.reachability_status, "steps": steps}


def analyze(ctx, method, args):
    import oci.vn_monitoring as vn
    region = args.get("region")
    if not isinstance(region, str) or region not in ctx.subscribed_regions():
        return 400, {"error": "Select a subscribed region."}
    try:
        service = ctx.client(vn.VnMonitoringClient, region)
        if method == "GET":
            job = args.get("job", "")
            if not re.fullmatch(r"[A-Za-z0-9._:-]{8,512}", job):
                return 400, {"error": "Invalid analysis reference."}
            work = service.get_work_request(job).data
            if work.status in ("ACCEPTED", "IN_PROGRESS", "WAITING"):
                return 200, {"status": "PENDING", "job": job}
            if work.status != "SUCCEEDED":
                return 200, {"status": "UNKNOWN", "message": "OCI could not complete the analysis. Check Network Path Analyzer service permissions."}
            items = service.list_work_request_results(job).data.items
            paths = [_route(p.forward_route) for result in items for p in getattr(result, "paths", []) or []]
            statuses = {p["status"] for p in paths}
            status = next(iter(statuses)) if len(statuses) == 1 else "INDETERMINATE"
            return 200, {"status": status, "paths": paths}
        vid, proto, port = (args.get(k) for k in ("vnic", "protocol", "port"))
        if (not isinstance(vid, str) or not re.fullmatch(r"ocid1\.vnic\.[\w.-]{5,490}", vid)
                or proto not in ("TCP", "UDP") or type(port) is not int or not 1 <= port <= 65535):
            return 400, {"error": "Choose a VNIC and a TCP or UDP port."}
        nic = ctx.client(oci.core.VirtualNetworkClient, region).get_vnic(vid).data
        if not nic.public_ip:
            return 200, {"status": "PRIVATE", "message": "No primary public IPv4 address on this VNIC. Indirect and secondary paths are not assessed."}
        m = vn.models
        params = m.TcpProtocolParameters if proto == "TCP" else m.UdpProtocolParameters
        details = m.AdhocGetPathAnalysisDetails(
            compartment_id=nic.compartment_id, protocol=6 if proto == "TCP" else 17,
            source_endpoint=m.IpAddressEndpoint(address="192.0.2.1"),
            destination_endpoint=m.IpAddressEndpoint(address=nic.public_ip),
            protocol_parameters=params(destination_port=port, source_port=49152),
            query_options=m.QueryOptions(is_bi_directional_analysis=False))
        result = service.get_path_analysis(details, retry_strategy=oci.retry.NoneRetryStrategy())
        return 200, {"status": "PENDING", "job": result.headers["opc-work-request-id"]}
    except oci.exceptions.ServiceError as exc:
        return 502, {"error": f"Network Path Analyzer unavailable (OCI {exc.status}). Verify VNIC and analysis access."}
    except (oci.exceptions.RequestException, TimeoutError):
        return 504, {"error": "Network Path Analyzer timed out."}
