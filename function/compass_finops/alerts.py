import json
import os
import re
from functools import lru_cache
from pathlib import Path

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from urllib.parse import urlencode

import oci

if __package__:
    from .finops import REPORT, path_info, rollup
else:
    from finops import REPORT, path_info, rollup


DAILY_LIMIT = Decimal("25")
ALERT_STATE = "private/resource-cost-alerts.json"
MAX_MESSAGE_BYTES = 48_000


def collect_resource_spend(report_rollups, hierarchy):
    primary = hierarchy.get("paths", {})
    children = hierarchy.get("childTenancies", {})
    resources = defaultdict(lambda: {"cost": Decimal(0), "names": set(), "services": set(),
                                    "regions": set(), "paths": set()})
    for charges in report_rollups:
        for (tenant, compartment, region, currency, service, resource, compartment_id, name), cost in charges.items():
            if currency != "USD" or not resource:
                continue
            record = resources[tenant, resource]
            record["cost"] += cost
            if name:
                record["names"].add(name)
            record["services"].add(service)
            record["regions"].add(region)
            chain, _ = path_info(tenant, compartment_id, compartment, children.get(tenant, primary))
            record["paths"].add(chain[-1])
    return sorted(((key, value) for key, value in resources.items() if value["cost"] > DAILY_LIMIT),
                  key=lambda item: (-item[1]["cost"], item[0]))


@lru_cache(maxsize=1)
def _search_types():
    # Standalone alert deployments may omit the Resource Search catalog.
    catalog = Path(__file__).with_name("search_types.json")
    return set(json.loads(catalog.read_text())) if catalog.exists() else set()


def resource_search_url(resource, region):
    params = {"region": region}
    match = re.fullmatch(r"ocid1\.([a-z0-9_-]+)\.[a-z0-9_-]+\.[a-z0-9_.-]+", resource, re.I)
    if match:
        kind = match[1].lower()
        target = f"{kind} resources return alladditionalfields" if kind in _search_types() else "all resources"
        params["sq"] = f"query {target} where identifier= '{resource}' sorted by timeCreated DESC"
    else:
        params["q"] = resource
    return "https://cloud.oracle.com/search/resources?" + urlencode(params)


def message_parts(day, resources):
    header = (f"OCI resource cost alert for {day} UTC\n"
              f"{len(resources)} resources exceeded $25 USD in total effective cost for the day.\n\n")
    prefix = len(header.encode("utf-8"))
    parts, rows, size = [], [], prefix
    for (tenant, resource), record in resources:
        regions = sorted(record["regions"] - {"Unassigned"})
        search = resource_search_url(resource, regions[0] if regions else "us-ashburn-1")
        names = ", ".join(sorted(record["names"]))
        heading = f"{names} | " if names else ""
        block = (f"{heading}${record['cost']:,.2f} USD\n"
                 f"Tenancy: {tenant}\nService: {', '.join(sorted(record['services']))}\n"
                 f"Compartment: {', '.join(sorted(record['paths']))}\nRegion: {', '.join(regions) or 'Unassigned'}\n"
                 f"Resource ID: {resource}\nOCI Console: {search}\n\n")
        block_size = len(block.encode("utf-8"))
        if prefix + block_size > MAX_MESSAGE_BYTES:
            # Keep the identifying fields if the resource has an unusually long metadata history.
            block = f"${record['cost']:,.2f} USD\nTenancy: {tenant}\nResource ID: {resource}\nOCI Console: {search}\n\n"
            block_size = len(block.encode("utf-8"))
        if rows and size + block_size > MAX_MESSAGE_BYTES:
            parts.append(header + "".join(rows))
            rows, size = [], prefix
        rows.append(block)
        size += block_size
    if rows:
        parts.append(header + "".join(rows))
    return parts


def list_reports(store, namespace, bucket, day):
    prefix = f"FOCUS Reports/{day:%Y/%m/%d}/"
    start = None
    while True:
        page = store.list_objects(namespace, bucket, prefix=prefix, start=start).data
        yield from (item.name for item in page.objects if REPORT.fullmatch(item.name))
        start = page.next_start_with
        if not start:
            return


def publish_once(store, notification, namespace, bucket, topic, day, number, total, body, *, spike=False):
    entry = f"{day}:spike" if spike else f"{day}:{number}"
    try:
        previous = store.get_object(namespace, bucket, ALERT_STATE)
    except oci.exceptions.ServiceError as error:
        if error.status != 404:
            raise
        ledger = {}
        conditions = {"if_none_match": "*"}
    else:
        with previous.data as raw:
            ledger = json.load(raw.raw)
        if entry in ledger and ledger[entry]["status"] != "retryable":
            return False
        conditions = {"if_match": previous.headers["etag"]}
    ledger[entry] = {"status": "pending"}
    try:
        claim = store.put_object(namespace, bucket, ALERT_STATE, json.dumps(ledger).encode(),
                                 content_type="application/json", **conditions)
    except oci.exceptions.ServiceError as error:
        if error.status == 412:
            return False
        raise
    title = f"OCI FinOps | {day} UTC | Resource spend over $25"
    if spike:
        title = f"OCI FinOps | {day} UTC | Daily spend increased by over $50"
    if total > 1:
        title += f" ({number}/{total})"
    try:
        result = notification.publish_message(topic, oci.ons.models.MessageDetails(title=title, body=body),
                                              retry_strategy=oci.retry.NoneRetryStrategy())
    except oci.exceptions.ServiceError as error:
        if 400 <= error.status < 500 and error.status != 408:
            ledger[entry] = {"status": "retryable"}
            store.put_object(namespace, bucket, ALERT_STATE, json.dumps(ledger).encode(), if_match=claim.headers["etag"],
                             content_type="application/json")
        raise
    ledger[entry] = {"status": "sent", "messageId": result.data.message_id}
    store.put_object(namespace, bucket, ALERT_STATE, json.dumps(ledger).encode(), if_match=claim.headers["etag"],
                     content_type="application/json")
    return True


def alert_run(*, dry_run=False):
    # Wait for the FOCUS publishing delay and the next staged copy before assessing a full UTC day.
    day = datetime.now(UTC).date() - timedelta(days=2)
    date_key = day.isoformat()
    namespace = os.environ["FINOPS_NAMESPACE"]
    source, web = os.environ["FINOPS_SOURCE_BUCKET"], os.environ["FINOPS_WEB_BUCKET"]
    signer = oci.auth.signers.get_resource_principals_signer()
    store = oci.object_storage.ObjectStorageClient({}, signer=signer, timeout=(5, 60))
    files = list(list_reports(store, namespace, source, day))
    if not files:
        raise RuntimeError(f"No staged FOCUS cost reports were found for {date_key} UTC")
    with store.get_object(namespace, web, "private/compartment-paths.json").data as raw:
        hierarchy = json.load(raw.raw)

    totals = {}

    def loaded_charges(report_day, names):
        stamp = report_day.isoformat()
        for filename in names:
            with store.get_object(namespace, source, filename).data as raw:
                raw.raw.decode_content = False
                days, _ = rollup(raw.raw, filename, include_tags=False)
            charges = days.get(stamp, {})
            usd = [cost for key, cost in charges.items() if key[3] == "USD"]
            if usd:
                totals[stamp] = totals.get(stamp, Decimal(0)) + sum(usd)
            yield charges

    resources = collect_resource_spend(loaded_charges(day, files), hierarchy)
    previous = day - timedelta(days=1)
    for _ in loaded_charges(previous, list_reports(store, namespace, source, previous)):
        pass
    baseline = totals.get(previous.isoformat())
    current = totals.get(date_key)
    delta = current - baseline if current is not None and baseline is not None else None
    spike = delta is not None and delta > Decimal("50")
    messages = message_parts(date_key, resources)
    sent = 0
    if (messages or spike) and not dry_run:
        topic = os.environ["FINOPS_ALERT_TOPIC"]
        notifications = oci.ons.NotificationDataPlaneClient(
            {}, signer=signer, service_endpoint=os.environ["FINOPS_ALERT_TOPIC_ENDPOINT"], timeout=(5, 20))
        for index, body in enumerate(messages, 1):
            sent += publish_once(store, notifications, namespace, web, topic, date_key, index, len(messages), body)
        if spike:
            body = (f"Total USD effective cost increased by ${delta:,.2f}.\n"
                    f"{previous} UTC: ${baseline:,.2f}\n{day} UTC: ${current:,.2f}")
            sent += publish_once(store, notifications, namespace, web, topic, date_key, 1, 1, body, spike=True)
    return {"chargeDate": date_key, "sourceFiles": len(files), "resourcesOverLimit": len(resources),
            "dayOverDayIncreaseUSD": str(delta) if delta is not None else None, "spike": spike,
            "notificationsPublished": sent, "dryRun": dry_run}
