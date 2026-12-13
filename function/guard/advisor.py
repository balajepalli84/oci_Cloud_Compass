"""Customer advisory settings and read-only regional load balancer inspection."""
import json
import time
from functools import lru_cache
from pathlib import Path
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
import oci
from requests.exceptions import RequestException

RULE = "lb-direct-certificate"
TITLE = "Load balancers using directly uploaded certificates"
SETTINGS = "advisory/rules.json"


CATALOG = {r["id"]: r for r in json.loads(Path(__file__).with_name("advisory_catalog.json").read_text(encoding="utf-8"))}


def rules(store):
    settings = store.get_json(SETTINGS) or {}
    return [dict(rule, enabled=settings.get(key, True)) for key, rule in CATALOG.items()
            if not rule.get("cis") and not rule.get("configuration_rule")]


def enabled(store, rule=RULE):
    return (store.get_json(SETTINGS) or {}).get(rule, True)


def save_enabled(store, value, rule=RULE):
    raw, version = store.get_with_etag(SETTINGS)
    settings = json.loads(raw) if raw else {}
    settings[rule] = value
    body = json.dumps(settings)
    return store.put_if_match(SETTINGS, body, version) if version else store.put_new(SETTINGS, body)


def direct_attachments(lb):
    found = []
    for kind, endpoints in (("Listener", lb.listeners), ("Backend set", lb.backend_sets)):
        for name, endpoint in sorted((endpoints or {}).items()):
            ssl = endpoint.ssl_configuration
            if ssl and ssl.certificate_name and not ssl.certificate_ids:
                found.append({"kind": kind, "name": name, "certificate": ssl.certificate_name})
    return found


def inspect_page(ctx, region, page):
    search = ctx.client(oci.resource_search.ResourceSearchClient, region=region, timeout=(4, 12))
    lb_client = ctx.client(oci.load_balancer.LoadBalancerClient, region=region, timeout=(4, 12))
    query = oci.resource_search.models.StructuredSearchDetails(type="Structured", query="query loadbalancer resources")
    response = search.search_resources(query, limit=12, page=page, retry_strategy=oci.retry.NoneRetryStrategy())
    def inspect(resource):
        try:
            lb = lb_client.get_load_balancer(resource.identifier, retry_strategy=oci.retry.NoneRetryStrategy()).data
        except (oci.exceptions.ServiceError, oci.exceptions.RequestException, RequestException) as exc:
            return None, f"{resource.display_name or resource.identifier}: {getattr(exc, 'code', type(exc).__name__)}"
        matches = direct_attachments(lb)
        if not matches:
            return None, None
        return {"id": lb.id, "name": lb.display_name, "region": region,
                "compartment": lb.compartment_id, "attachments": matches}, None
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(inspect, response.data.items))
    return {"items": [item for item, _ in results if item], "errors": [err for _, err in results if err],
            "next": response.headers.get("opc-next-page")}

SNAPSHOT = "overview/advisory-load-balancers.json"
CHECKPOINT = "overview/advisory-progress.json"


def start(svc):
    from . import advisory_inventory
    advisory_inventory.start(svc)
    if not enabled(svc.config_store):
        return
    started = datetime.now(timezone.utc).isoformat()
    raw, etag = svc.store.get_with_etag(CHECKPOINT)
    if raw and json.loads(raw)["started"] >= started:
        return
    state = {"started": started, "regions": svc.ctx.subscribed_regions(), "index": 0,
             "page": None, "items": [], "errors": []}
    body = json.dumps(state)
    saved = svc.store.put_if_match(CHECKPOINT, body, etag) if etag else svc.store.put_new(CHECKPOINT, body)
    if saved:
        enqueue(svc, started)


def enqueue(svc, started):
    failed = svc.continuation.dispatch([{"advisory_refresh": started}], budget_s=12)
    if failed:
        raise RuntimeError("Could not queue the Cloud Advisor refresh")


def resume(svc, started):
    if started.startswith("catalog/"):
        from . import advisory_inventory
        return advisory_inventory.resume(svc, started.split("/", 1)[1])
    raw, etag = svc.store.get_with_etag(CHECKPOINT)
    state = json.loads(raw) if raw else {}
    if state.get("started") != started or not enabled(svc.config_store):
        return {"status": "superseded or disabled"}
    deadline = time.monotonic() + min(75, max(1, svc.time_budget - 45))
    while state["index"] < len(state["regions"]):
        region = state["regions"][state["index"]]
        try:
            page = inspect_page(svc.ctx, region, state["page"])
            state["items"].extend(page["items"])
            state["errors"].extend(region + " Â· " + msg for msg in page["errors"])
            state["page"] = page["next"]
        except (oci.exceptions.ServiceError, oci.exceptions.RequestException, RequestException) as exc:
            state["errors"].append(region + " Â· " + getattr(exc, "code", type(exc).__name__))
            state["page"] = None
        if not state["page"]:
            state["index"] += 1
        if time.monotonic() >= deadline and state["index"] < len(state["regions"]):
            if svc.store.put_if_match(CHECKPOINT, json.dumps(state), etag):
                enqueue(svc, started)
            return {"status": "continuing"}
    old, version = svc.store.get_with_etag(SNAPSHOT)
    if old and json.loads(old)["started"] >= started:
        return {"status": "already published"}
    summary = {"started": started, "items": sorted({r["id"]: r for r in state["items"]}.values(),
               key=lambda row: (row["name"], row["id"])), "errors": state["errors"], "regions": state["regions"]}
    body = json.dumps(summary)
    saved = svc.store.put_if_match(SNAPSHOT, body, version) if version else svc.store.put_new(SNAPSHOT, body)
    if not saved:
        latest = svc.store.get_json(SNAPSHOT)
        if not latest or latest["started"] < started:
            enqueue(svc, started)
    return {"status": "complete", "matches": len(summary["items"]), "errors": len(summary["errors"])}

@lru_cache(maxsize=8)
def _recommendations(ctx, interval):
    client = ctx.client(oci.optimizer.OptimizerClient, region=ctx.home_region)
    result = oci.pagination.list_call_get_all_results(client.list_recommendations, ctx.tenancy_id, True, lifecycle_state="ACTIVE")
    return {item.name: item.id for item in result.data}


def recommendation_page(svc, rule, token):
    ctx = svc.ctx
    if rule.get("cis"):
        from . import viewer
        snapshot = svc.store.get_json(viewer.OVERVIEW_SNAPSHOT)
        if snapshot is None:
            return {"pending": True, "items": []}
        records = [r for r in snapshot["findings"] if r.get("rule_id") == rule["cis"]]
        visible = viewer.apply_suppressions(svc, {"findings":records})["findings"]
        assessment = svc.store.get_json(viewer.CIS_SCAN_SNAPSHOT) or {}
        outcome = assessment.get("outcomes", {}).get(rule["cis"])
        issues = []
        if outcome in (None, "Incomplete"):
            reason = next((r["reason"] for r in assessment.get("unassessed", [])
                           if r["rule_id"] == rule["cis"]), "The latest scan has no complete assessment for this control.")
            issues.append(reason)
        return {"started":snapshot["built_at"], "errors":issues, "items":[
            {"key":r["key"],"id":r["resource_id"],"name":r.get("resource_name") or r["resource_id"],
             "region":r.get("region"),"compartment":r.get("compartment_path"),"evidence":r.get("message") or rule["why"]}
            for r in visible if r["status"] in ("NEW","OPEN")]}
    if rule["id"] == "nosql-read-limit":
        region = ctx.home_region
        limit = ctx.client(oci.limits.LimitsClient,region=region).get_resource_availability(
            "nosql", "read-unit-count", ctx.tenancy_id).data
        if limit.available is None or limit.used is None:
            raise ValueError("OCI did not report read-unit availability.")
        total = limit.used + limit.available
        low = total > 0 and limit.used >= total * 0.8
        return {"items":[{"id":ctx.tenancy_id,"name":"Regional NoSQL read units","region":region,
                "evidence":f"{limit.used} units used, {limit.available} available. The advisory threshold is 80%."}] if low else []}
    recommendation = _recommendations(ctx, int(time.monotonic() // 300)).get(rule["id"][4:])
    if not recommendation:
        return {"unavailable":True,"items":[]}
    client = ctx.client(oci.optimizer.OptimizerClient, region=ctx.home_region)
    page = client.list_resource_actions(ctx.tenancy_id, True, recommendation_id=recommendation,
                                        status="PENDING", lifecycle_state="ACTIVE", limit=50, page=token)
    rows = []
    for a in page.data.items:
        metadata = {**(a.metadata or {}), **(a.extended_metadata or {})}
        fields = {"lifecycleState":"Resource state", "recommendedShape":"Recommended shape",
                  "recommendedMinBandwidth":"Recommended minimum bandwidth (Mbps)",
                  "recommendedMaxBandwidth":"Recommended maximum bandwidth (Mbps)"}
        facts = {label:metadata[key] for key,label in fields.items()
                 if isinstance(metadata.get(key), (str, int, float)) and metadata[key] != ""}
        if a.estimated_cost_saving and metadata.get("currencyCode"):
            facts["Estimated monthly savings"] = f"{metadata['currencyCode']} {a.estimated_cost_saving:,.2f}"
        rows.append({"key":a.id,"id":a.resource_id,"name":a.name or a.resource_id,"region":metadata.get("region"),
                     "compartment":a.compartment_name or a.compartment_id,"compartment_id":a.compartment_id,
                     "resource_type":a.resource_type,"facts":facts,
                     "observed":a.time_updated.isoformat() if a.time_updated else None,
                     "evidence":f"OCI Cloud Advisor reports a pending recommendation for this {a.resource_type or 'resource'}.",
                     })
    return {"items":rows,"next":page.headers.get("opc-next-page")}
