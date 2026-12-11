"""Preview one OCI Audit operation and extend Config Guard's connector filter."""
from __future__ import annotations

import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import oci

from .changes import _succeeded
from .status import _deployment

EVENT_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,127}")
EVENT_TYPE = re.compile(r"com\.oraclecloud\.[A-Za-z0-9_.-]{1,240}")
# Static identity-domain lifecycle clauses shipped alongside OCI operation names.
DOMAIN_CLAUSE = re.compile(
    r"data\.additionalDetails\.eventId\s*=\s*'admin\.(?:app\.(?:create|update|delete|activated|deactivated)|appclientsecretregenerator\.create)\.success'"
    r"|data\.request\.path\s*=\s*'\*AppClientSecretRegenerator\*'"
)
COMPARTMENT = re.compile(r"ocid1\.(?:tenancy|compartment)\.[A-Za-z0-9.]{1,250}")
CLAUSE = re.compile(r"data\.eventName\s*=\s*'(" + EVENT_NAME.pattern + r")'")
NO_RETRY = oci.retry.NoneRetryStrategy()
REGIONAL_CONNECTORS = "audit-connectors.json"


class AuditAlertError(Exception):
    def __init__(self, message, status=422):
        super().__init__(message)
        self.status = status


def connector_config(svc):
    dep = _deployment(svc) or {}
    config = dep.get("connector") or {}
    if not getattr(svc, "audit_alerts_enabled", False) or not config.get("id"):
        raise AuditAlertError("Audit alert setup requires the Config Guard Audit connector and Admin permissions.", 503)
    return config, dep.get("region") or svc.ctx.default_region


def _regions(svc, home_region, connectors):
    subscribed = getattr(svc.ctx, "subscribed_regions", None)
    regions = set(subscribed()) if subscribed else {home_region}
    allowed = getattr(svc, "audit_alert_regions", None)
    if getattr(svc, "relay_registry", None):
        return sorted(regions.intersection(connectors))
    return sorted(regions & allowed if allowed else regions)


def _connectors(svc, config, home_region):
    registry = svc.config_store.get_json(REGIONAL_CONNECTORS) or {}
    registry = dict(registry)
    store = getattr(svc, "relay_registry", None)
    if store:
        for marker in store.list("connectors/"):
            parts = marker.split("/")
            if len(parts) == 3 and parts[2].startswith("ocid1.serviceconnector."):
                registry[parts[1]] = parts[2]
    return {**registry, **(config.get("regional_ids") or {}), home_region: config["id"]}


def coverage(svc):
    config, home = connector_config(svc)
    connectors = _connectors(svc, config, home)
    return {"regions": [region for region in _regions(svc, home, connectors) if connectors.get(region)]}


def preview(svc, payload, *, selected_type=None) -> dict:
    """Search the last hour in the selected scope in each enabled region."""
    config, home_region = connector_config(svc)
    name = str(payload.get("event_name") or "").strip()
    if not EVENT_NAME.fullmatch(name):
        raise AuditAlertError("Enter the exact Audit event name, such as UpdateBucket.")
    compartment = str(payload.get("compartment_id") or svc.ctx.tenancy_id).strip()
    if not COMPARTMENT.fullmatch(compartment):
        raise AuditAlertError("Enter a valid compartment OCID or leave it blank to search the tenancy root.")
    end = datetime.now(timezone.utc).replace(microsecond=0)
    start = end - timedelta(hours=1)
    log_group = "_Audit_Include_Subcompartment" if compartment == svc.ctx.tenancy_id else "_Audit"
    connectors = _connectors(svc, config, home_region)
    regions = _regions(svc, home_region, connectors)
    if selected_type:
        regions = [region for region in regions if connectors.get(region)]
    if not regions:
        raise AuditAlertError("No eligible OCI regions are ready for this search.", 424)

    def search(region):
        monitored = bool(connectors.get(region))
        try:
            result = _preview_region(svc, region, f"{compartment}/{log_group}", name, start, end, selected_type)
            return {**result, "monitored": monitored}
        except Exception as e:  # a regional outage must not hide results from other regions
            message = str(getattr(e, "message", None) or e)[:200]
            return {"region": region, "monitored": monitored, "matches": [], "samples": [], "error": message, "truncated": False}

    with ThreadPoolExecutor(max_workers=min(len(regions), 48)) as pool:
        results = list(pool.map(search, regions))
    totals = {}
    for result in results:
        for match in result.get("matches", []):
            kind = match["event_type"]
            totals[kind] = totals.get(kind, 0) + match["count"]
    canonical_name = next((row["validated_name"] for row in results if row.get("validated_name")), None)
    return {"event_name": name, "compartment_id": compartment, "regions": results,
            "validated_name": canonical_name,
            "truncated": any(row.get("truncated", False) for row in results),
            "matches": [{"event_type": kind, "count": count} for kind, count in sorted(totals.items())],
            "samples": [sample for row in results for sample in row.get("samples", [])][:8]}


def _preview_region(svc, region, scope, name, start, end, selected_type):
    client = svc.ctx.client(oci.loggingsearch.LogSearchClient, region, timeout=(2, 22), retry_strategy=NO_RETRY)
    query = f'''search "{scope}" | lower(data.eventName) = '{name.lower()}' '''
    if selected_type:
        query += f"and type = '{selected_type}'"
    details = oci.loggingsearch.models.SearchLogsDetails(
        search_query=query.strip(), time_start=start, time_end=end, is_return_field_info=False)
    counts, samples = {}, []
    deadline = time.monotonic() + 24
    page = None
    for _ in range(5):
        try:
            response = client.search_logs(details, limit=100, **({"page": page} if page else {}))
        except (oci.exceptions.RequestException, oci.exceptions.ConnectTimeout) as e:
            if page:
                break
            raise AuditAlertError("OCI Audit did not respond in time. Run Preview again to retry.", 504) from e
        for raw in response.data.results:
            event = raw.data.get("logContent") or {}
            data = event.get("data") or {}
            observed = data.get("eventName") or ""
            if observed.lower() != name.lower():
                continue
            kind = event.get("type") or ""
            if not _succeeded((data.get("response") or {}).get("status")) or not EVENT_TYPE.fullmatch(kind):
                continue
            if kind == selected_type:
                return {"region": region, "validated_name": observed}
            counts[kind] = counts.get(kind, 0) + 1
            if len(samples) < 8:
                samples.append({"event_type": kind, "event_time": event.get("time"),
                                "resource_name": data.get("resourceName"), "resource_id": data.get("resourceId")})
        page = response.next_page
        if not page or time.monotonic() >= deadline:
            break
    return {"region": region, "truncated": bool(page),
            "matches": [{"event_type": k, "count": counts[k]} for k in sorted(counts)], "samples": samples}


def event_names(condition):
    """Accept the plain OR filter emitted by this stack, including OCI's spacing."""
    if not isinstance(condition, str):
        raise AuditAlertError("The connector has no event-name filter.")
    names = []
    for clause in re.split(r"\s+or\s+", condition.strip(), flags=re.I):
        match = CLAUSE.fullmatch(clause.strip())
        if match:
            names.append(match.group(1))
        elif not DOMAIN_CLAUSE.fullmatch(clause.strip()):
            raise AuditAlertError("The connector filter uses custom conditions. Review it in Connector Hub before adding this alert.")
    return names


def _filter_task(connector):
    tasks = connector.tasks or []
    if len(tasks) != 1 or tasks[0].kind != "logRule":
        raise AuditAlertError("The connector must have a single log filter task to add an event here.")
    return tasks[0].condition


def ensure_delivery(svc, name):
    """Confirm delivery in every region registered for Audit alerts."""
    if not EVENT_NAME.fullmatch(name):
        raise AuditAlertError("Invalid Audit event name.")
    home_config, home_region = connector_config(svc)
    connectors = _connectors(svc, home_config, home_region)
    regions = [region for region in _regions(svc, home_region, connectors) if connectors.get(region)]
    if not regions:
        raise AuditAlertError("No Audit connectors are registered in the subscribed regions.", 409)

    def ensure(region):
        try:
            _ensure_region(svc, name, region, connectors[region])
            return None
        except Exception as e:
            return f"{region} ({str(getattr(e, 'message', None) or e)[:160]})"

    with ThreadPoolExecutor(max_workers=min(len(regions), 48)) as pool:
        failures = [failure for failure in pool.map(ensure, regions) if failure]
    if failures:
        raise AuditAlertError("Could not confirm delivery in all monitored regions. Retry Add alert after checking: "
                              + ", ".join(failures), 409)


def _ensure_region(svc, name, region, cid):
    client = svc.ctx.client(oci.sch.ServiceConnectorClient, region, timeout=(2, 4), retry_strategy=NO_RETRY)
    current = client.get_service_connector(cid)
    if current.data.lifecycle_state != "ACTIVE":
        raise AuditAlertError("The Audit connector is not active. Check Connector Hub and retry.", 409)
    condition = _filter_task(current.data)
    if name in event_names(condition):
        return False
    etag = current.headers.get("etag")
    if not etag:
        raise AuditAlertError("Connector Hub did not return an ETag. Retry the request.", 409)
    task = oci.sch.models.LogRuleTaskDetails(kind="logRule", condition=f"{condition} or data.eventName='{name}'")
    details = oci.sch.models.UpdateServiceConnectorDetails(tasks=[task])
    client.update_service_connector(cid, details, if_match=etag)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        latest = client.get_service_connector(cid).data
        if latest.lifecycle_state == "ACTIVE" and name in event_names(_filter_task(latest)):
            return True
        time.sleep(1)
    raise AuditAlertError("Connector Hub has not confirmed the filter update. Retry Add alert after it finishes.", 409)


def live_connector(svc):
    config, region = connector_config(svc)
    client = svc.ctx.client(oci.sch.ServiceConnectorClient, region, timeout=(2, 4), retry_strategy=NO_RETRY)
    live = client.get_service_connector(config["id"]).data
    condition = _filter_task(live)
    return {**config, "filter": condition, "event_names": event_names(condition), "lifecycle_state": live.lifecycle_state}
