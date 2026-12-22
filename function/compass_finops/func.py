import gzip
import hashlib
import hmac
import io
import json
import logging
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from collections import Counter, defaultdict
from datetime import UTC, date, datetime, timedelta
from email.utils import parsedate_to_datetime
from itertools import chain, groupby
from threading import Lock
from urllib.parse import parse_qs, unquote, urlsplit

import oci
from fdk import response

if __package__:
    from .alerts import alert_run
    from .budgets import compartment_budget_records, read_budget_snapshot
    from .finops import (MAX_REPORT_DAYS, REPORT, build_compartment_paths, compact_charge_blocks, dashboard,
                         file_key, pack, rollup, select_days, service_anomalies, service_spend, unpack)
else:
    from alerts import alert_run
    from budgets import compartment_budget_records, read_budget_snapshot
    from finops import (MAX_REPORT_DAYS, REPORT, build_compartment_paths, compact_charge_blocks, dashboard,
                        file_key, pack, rollup, select_days, service_anomalies, service_spend, unpack)


LOG = logging.getLogger(__name__)
TABLE = os.environ.get("FINOPS_TABLE_NAME", "FinOpsDashboardFiles")
if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", TABLE):
    raise ValueError("Invalid FINOPS_TABLE_NAME")
COMPARTMENT_LOOKUP = "private/compartment-paths.json"
CHILD_BUDGET_LOOKUP = "private/child-compartment-budgets.json"
ASSET = re.compile(r"(?:index\.html|auth-config\.json|assets/[A-Za-z0-9_.-]+\.(?:js|css))\Z")
RESOURCE_OCID = re.compile(r"ocid1\.[a-z0-9_-]+\.[a-z0-9_-]+\.[a-z0-9_.-]*[a-z0-9]\Z")
DAY_CACHE = {}
DAY_CACHE_LOCK = Lock()
CLIENTS = None
CLIENTS_LOCK = Lock()
SNAPSHOT_WINDOWS = (7, 14, 30)
SNAPSHOT_PREFIX = "private/dashboard-cache/v1"
ROLLING_DAYS = 62
ROLLING_SLOTS = 10
ROLLING_PREFIX = "private/rolling-cache/v1"
ROLLING_FORMAT = 2
SERVICE_ANOMALY_PREFIX = "private/service-cost-anomalies/v1"
SERVICE_ANOMALY_LOG = SERVICE_ANOMALY_PREFIX + "/recent.json.gz"
SNAPSHOT_RETRY = oci.retry.RetryStrategyBuilder(
    max_attempts=3, total_elapsed_time_seconds=2,
    retry_base_sleep_time_seconds=0.2, retry_max_wait_between_calls_seconds=0.5,
    backoff_type=oci.retry.BACKOFF_FULL_JITTER_VALUE,
).get_retry_strategy()


class InvalidRequest(ValueError):
    pass


class RollingCacheUnavailable(RuntimeError):
    pass


class SnapshotCache:
    def __init__(self, name, initial, *, ttl=300, retry_after=30):
        self.name = name
        self.value = initial
        self.ttl = ttl
        self.retry_after = retry_after
        self.refresh_after = 0
        self.last_error = ""
        self.lock = Lock()

    def read(self, load):
        with self.lock:
            if time.monotonic() < self.refresh_after:
                return self.value
            try:
                self.value = load()
            except (oci.exceptions.ServiceError, ValueError, OSError) as error:
                self.last_error = (f"OCI {error.operation_name} returned HTTP {error.status} ({error.code})."
                                   if isinstance(error, oci.exceptions.ServiceError)
                                   else f"Reading the saved data failed ({type(error).__name__}).")
                LOG.exception("Could not refresh %s", self.name)
                self.refresh_after = time.monotonic() + self.retry_after
            else:
                self.last_error = ""
                self.refresh_after = time.monotonic() + self.ttl
            return self.value


PATH_CACHE = SnapshotCache("compartment hierarchy", {})
BUDGET_CACHE = SnapshotCache("budget snapshot", {"rows": [], "asOf": None})
CHILD_BUDGET_CACHE = SnapshotCache("child budget snapshots", {})
DASHBOARD_CACHE = {size: SnapshotCache(f"{size}-day dashboard snapshot", None, ttl=60, retry_after=5)
                   for size in SNAPSHOT_WINDOWS}
ROLLING_CACHE = {slot: SnapshotCache(f"rolling charge cache slot {slot}", None, ttl=60, retry_after=5)
                 for slot in range(ROLLING_SLOTS)}


def clients():
    global CLIENTS
    with CLIENTS_LOCK:
        if CLIENTS is None:
            signer = oci.auth.signers.get_resource_principals_signer()
            CLIENTS = (
                oci.object_storage.ObjectStorageClient({}, signer=signer, timeout=(5, 55)),
                oci.nosql.NosqlClient({}, signer=signer, timeout=(5, 35)),
            )
        return CLIENTS


def json_reply(ctx, data, status=200):
    return response.Response(ctx, status_code=status, response_data=json.dumps(data, ensure_ascii=True),
                             headers={"Content-Type": "application/json", "Cache-Control": "no-store",
                                      "X-Content-Type-Options": "nosniff"})


def write_row(db, row):
    details = oci.nosql.models.UpdateRowDetails(compartment_id=os.environ["FINOPS_COMPARTMENT"], value=row)
    db.update_row(TABLE, details, retry_strategy=oci.retry.DEFAULT_RETRY_STRATEGY)


def ingest(ctx, event):
    namespace = os.environ["FINOPS_NAMESPACE"]
    bucket = os.environ["FINOPS_SOURCE_BUCKET"]
    data = event.get("data", {})
    details = data.get("additionalDetails", {})
    path = data.get("resourceName", "")
    if (event.get("eventType") != "com.oraclecloud.objectstorage.createobject" or
            details.get("namespace") != namespace or details.get("bucketName") != bucket or
            not REPORT.fullmatch(path)):
        return json_reply(ctx, {"skipped": True})
    return json_reply(ctx, load_report(namespace, bucket, path))


def load_report(namespace, bucket, path, period_prefix=""):
    store, db = clients()
    identity = file_key(path)
    try:
        existing = db.get_row(TABLE, ["period:" + period_prefix + "manifest", "fileKey:" + identity, "chunk:-1"],
                              compartment_id=os.environ["FINOPS_COMPARTMENT"], consistency="ABSOLUTE").data
    except oci.exceptions.ServiceError as error:
        if error.status != 404:
            raise
        existing = None
    if existing is not None and existing.value:
        return {"alreadyProcessed": True}
    hourly = defaultdict(Counter)
    with store.get_object(namespace, bucket, path).data as raw:
        raw.raw.decode_content = False
        by_day, latest = rollup(raw.raw, path, hourly=hourly)
    save_hourly(db, identity, hourly, latest, period_prefix)
    for day, rolled in by_day.items():
        for part, payload in enumerate(pack([*dims, str(cost)] for dims, cost in sorted(rolled.items()))):
            write_row(db, {"period": period_prefix + day, "fileKey": identity, "chunk": part, "payload": payload, "latest": ""})
        write_row(db, {"period": period_prefix + day, "fileKey": identity, "chunk": -1, "payload": "", "latest": latest})
    if os.environ.get("FINOPS_IMPORT_CACHE") == "1":
        # Publish after every affected partition is complete and before marking the file done.
        # A retry after a failed marker write must still be able to finish the import.
        stamp = datetime.now(UTC).isoformat(timespec="microseconds")
        for day in by_day:
            write_row(db, {"period": period_prefix + "cache-days", "fileKey": day, "chunk": -1,
                           "payload": identity, "latest": stamp})
    write_row(db, {"period": period_prefix + "manifest", "fileKey": identity, "chunk": -1, "payload": "", "latest": latest})
    return {"status": "loaded", "days": list(by_day), "latest": latest}


def poll_reports(probe=False):
    """Stream Oracle FOCUS objects into the same charge partitions used by Compass."""
    if __package__:
        from .focus_poll import poll
    else:
        from focus_poll import poll
    store, db = clients()
    namespace = os.environ["FINOPS_FOCUS_NAMESPACE"]
    bucket = os.environ["FINOPS_FOCUS_BUCKET"]
    key = file_key(namespace + "/" + bucket)
    def read_cursor():
        try:
            row = db.get_row(TABLE, ["period:focus:poll", "fileKey:" + key, "chunk:0"],
                             compartment_id=os.environ["FINOPS_COMPARTMENT"], consistency="ABSOLUTE").data.value
        except oci.exceptions.ServiceError as exc:
            if exc.status != 404:
                raise
            row = None
        return json.loads(row["payload"]) if row else None

    def save_cursor(cursor):
        write_row(db, {"period": "focus:poll", "fileKey": key, "chunk": 0,
                       "payload": json.dumps(cursor), "latest": ""})

    def load(namespace, bucket_name, path):
        return load_report(namespace, bucket_name, path, "priced:")
    result = poll(store, bucket, read_cursor, save_cursor, load, namespace=namespace, probe=probe)
    LOG.info("Direct FOCUS poll: %s", result)
    return result


def import_revisions(days, period_prefix=None):
    if os.environ.get("FINOPS_IMPORT_CACHE") != "1":
        return {}
    _, db = clients()
    if period_prefix is None:
        period_prefix = os.environ.get("FINOPS_PERIOD_PREFIX", "")
    query = oci.nosql.models.QueryDetails(
        compartment_id=os.environ["FINOPS_COMPARTMENT"], consistency="ABSOLUTE",
        statement=f"DECLARE $p STRING; $lo STRING; $hi STRING; SELECT fileKey, latest, payload FROM {TABLE} "
                  "WHERE period = $p AND fileKey >= $lo AND fileKey <= $hi",
        variables={"$p": period_prefix + "cache-days",
                   "$lo": days[0], "$hi": days[-1]})
    revisions = {}
    page = None
    while True:
        response = db.query(query, page=page, retry_strategy=oci.retry.DEFAULT_RETRY_STRATEGY)
        for row in response.data.items:
            revisions[row["fileKey"]] = (row["latest"], row["payload"])
        page = response.headers.get("opc-next-page")
        if not page:
            return revisions


def query_day(day, revision=None, *, period_prefix=None):
    day = date.fromisoformat(day).isoformat()
    key = (period_prefix, day, revision)
    with DAY_CACHE_LOCK:
        cached = DAY_CACHE.get(key)
        if cached is not None and time.monotonic() - cached[0] < 90:
            return cached[1]
    blocks, latest = query_charge_blocks(day, period_prefix=period_prefix)
    rows = list(chain.from_iterable(map(unpack, blocks)))
    with DAY_CACHE_LOCK:
        if key not in DAY_CACHE and len(DAY_CACHE) >= 32:
            del DAY_CACHE[min(DAY_CACHE, key=lambda key: DAY_CACHE[key][0])]
        DAY_CACHE[key] = time.monotonic(), (rows, latest)
    return rows, latest


def save_hourly(db, identity, hourly, latest, period_prefix=""):
    for day, rolled in hourly.items():
        period = period_prefix + "hour:" + day
        for part, payload in enumerate(pack([*dims, str(cost)] for dims, cost in sorted(rolled.items()))):
            write_row(db, {"period":period, "fileKey":identity, "chunk":part, "payload":payload, "latest":""})
        write_row(db, {"period":period, "fileKey":identity, "chunk":-1, "payload":"", "latest":latest})


def query_period(period, metadata_only=False, *, period_prefix=None):
    _, db = clients()
    columns = "fileKey, chunk, latest" if metadata_only else "fileKey, chunk, payload, latest"
    if period_prefix is None:
        period_prefix = os.environ.get("FINOPS_PERIOD_PREFIX", "")
    query = oci.nosql.models.QueryDetails(
        compartment_id=os.environ["FINOPS_COMPARTMENT"],
        statement=f"DECLARE $period STRING; SELECT {columns} FROM {TABLE} WHERE period = $period"
                  + (" AND chunk = -1" if metadata_only else ""),
        variables={"$period":period_prefix + period},
        consistency="ABSOLUTE",
    )
    page = None
    payloads = []
    complete = set()
    latest = ""
    while True:
        result = db.query(query, page=page, retry_strategy=oci.retry.DEFAULT_RETRY_STRATEGY)
        for item in result.data.items:
            if item["chunk"] == -1:
                complete.add(item["fileKey"])
                latest = max(latest, item["latest"])
            else:
                payloads.append((item["fileKey"], item["payload"]))
        page = result.headers.get("opc-next-page")
        if not page:
            break
    return payloads, complete, latest


def query_charge_blocks(day, *, period_prefix=None):
    payloads, complete, latest = query_period(date.fromisoformat(day).isoformat(), period_prefix=period_prefix)
    return [payload for identity, payload in payloads if identity in complete], latest


def hourly_spend(day, query, paths, budgets, *, period_prefix=None):
    _, expected, latest = query_period(day, metadata_only=True, period_prefix=period_prefix)
    if not expected:
        return None
    blocks, complete, _ = query_period("hour:" + day, period_prefix=period_prefix)
    if not expected.issubset(complete):
        return None
    by_hour = defaultdict(list)
    for identity, block in blocks:
        if identity in expected:
            for hour, *row in unpack(block):
                by_hour[hour].append(row)
    if not by_hour:
        return None
    start = datetime.fromisoformat(day).replace(tzinfo=UTC)
    hours = [(start + timedelta(hours=offset)).isoformat() for offset in range(24)]
    result = dashboard(hours, query, {hour:(by_hour[hour],"") for hour in hours}, budgets, paths)
    result["hourly"] = {"rows":result["charts"]["day"], "availableHours":result["availableDays"]}
    result["charts"]["day"] = [[day, result["total"]]]
    result["availableDays"] = [day]
    result["requestedDays"] = 1
    result["latestCharge"] = latest
    for group in result["unmappedCharges"]:
        group["firstDay"] = group["lastDay"] = day
    return result


def read_child_budget_snapshots(store, namespace, bucket):
    try:
        reply = store.get_object(namespace, bucket, CHILD_BUDGET_LOOKUP)
    except oci.exceptions.ServiceError as error:
        if error.status != 404:
            raise
        return {}, {"if_none_match": "*"}
    with reply.data as raw:
        snapshots = json.load(raw.raw)
    if not isinstance(snapshots, dict) or any(
            not isinstance(snapshot, dict) or not isinstance(snapshot.get("rows"), list)
            or not isinstance(snapshot.get("asOf"), str) for snapshot in snapshots.values()):
        raise ValueError("Invalid child budget snapshots")
    return snapshots, {"if_match": reply.headers["etag"]}


def get_budgets(child_snapshots=None):
    def load():
        store, _ = clients()
        response = store.get_object(os.environ["FINOPS_NAMESPACE"], "Cost_Usage_Reports", "oci_compartment_budgets.csv")
        with response.data as item:
            rows = read_budget_snapshot(item.raw.read().decode("utf-8-sig"))
        modified = response.headers.get("last-modified")
        return {"rows": rows, "asOf": parsedate_to_datetime(modified).isoformat() if modified else None}
    parent = {"rows": [], "asOf": None} if os.environ.get("FINOPS_MANAGED_CACHE") == "1" else BUDGET_CACHE.read(load)
    if child_snapshots is None:
        if os.environ.get("FINOPS_CHILD_BUDGETS") != "1":
            return parent

        def load_children():
            store, _ = clients()
            children, _ = read_child_budget_snapshots(store, os.environ["FINOPS_NAMESPACE"],
                                                       os.environ["FINOPS_WEB_BUCKET"])
            return children

        child_snapshots = CHILD_BUDGET_CACHE.read(load_children)
    if not child_snapshots:
        return parent
    rows = {(row["id"] or (row["name"], tuple(row["targets"]))): row
            for snapshot in (parent, *child_snapshots.values()) for row in snapshot["rows"]}
    stamps = [snapshot["asOf"] for snapshot in (parent, *child_snapshots.values()) if snapshot["asOf"]]
    return {"rows": list(rows.values()), "asOf": min(stamps, default=None)}


def refresh_child_budgets():
    targets = json.loads(os.environ.get("FINOPS_BUDGET_TENANCIES", "{}"))
    if not targets:
        return None, {}
    store, _ = clients()
    namespace, bucket = os.environ["FINOPS_NAMESPACE"], os.environ["FINOPS_WEB_BUCKET"]
    snapshots, conditions = read_child_budget_snapshots(store, namespace, bucket)
    client = oci.budget.BudgetClient({}, signer=oci.auth.signers.get_resource_principals_signer(), timeout=(5, 15))
    refreshed = {}
    for tenant, root in targets.items():
        try:
            reply = oci.pagination.list_call_get_all_results(client.list_budgets, root, target_type="ALL")
            rows = compartment_budget_records(reply.data)
        except oci.exceptions.ServiceError:
            LOG.exception("Could not refresh budgets for %s", tenant)
            continue
        snapshots[tenant] = {"rows": rows, "asOf": datetime.now(UTC).isoformat()}
        refreshed[tenant] = len(rows)
    if refreshed:
        store.put_object(namespace, bucket, CHILD_BUDGET_LOOKUP,
                         json.dumps(snapshots, separators=(",", ":")).encode(),
                         content_type="application/json", **conditions)
    return snapshots, refreshed


def read_compartment_lookup(store, namespace, bucket):
    reply = store.get_object(namespace, bucket, COMPARTMENT_LOOKUP)
    with reply.data as raw:
        hierarchy = json.load(raw.raw)
    if not isinstance(hierarchy, dict):
        raise ValueError("Expected a compartment hierarchy object")
    primary = hierarchy.get("paths", hierarchy)
    children = hierarchy.get("childTenancies", {})
    if not isinstance(children, dict) or ("paths" in hierarchy and not isinstance(hierarchy.get("tenancy"), str)):
        raise ValueError("Invalid compartment hierarchy tenancy")
    for lookup in (primary, *children.values()):
        if not isinstance(lookup, dict) or not lookup or any(
                not isinstance(chain, list) or any(not isinstance(segment, str) for segment in chain)
                for chain in lookup.values()):
            raise ValueError("Invalid compartment path lookup")
    return hierarchy, reply.headers.get("etag")


def get_compartment_paths():
    def load():
        store, _ = clients()
        hierarchy, _ = read_compartment_lookup(store, os.environ["FINOPS_NAMESPACE"], os.environ["FINOPS_WEB_BUCKET"])
        return hierarchy
    return PATH_CACHE.read(load)


def refresh_compartment_lookup():
    targets = json.loads(os.environ.get("FINOPS_COMPARTMENT_TENANCIES", "{}"))
    if not targets:
        return get_compartment_paths(), {}
    store, _ = clients()
    namespace, bucket = os.environ["FINOPS_NAMESPACE"], os.environ["FINOPS_WEB_BUCKET"]
    try:
        current, etag = read_compartment_lookup(store, namespace, bucket)
    except oci.exceptions.ServiceError as error:
        primary_tenant = os.environ.get("FINOPS_PRIMARY_TENANCY")
        if error.status != 404 or primary_tenant not in targets:
            raise
        current = {"tenancy": primary_tenant, "paths": {targets[primary_tenant]: []}, "childTenancies": {}}
        etag = None
    if "paths" not in current:
        raise ValueError("The primary compartment lookup or its ETag is missing")
    identity = oci.identity.IdentityClient({}, signer=oci.auth.signers.get_resource_principals_signer(),
                                          timeout=(5, 15))
    primary = current["paths"]
    children = dict(current.get("childTenancies", {}))
    refreshed = {}
    for tenant, root in targets.items():
        try:
            if root.startswith("ocid1.tenancy."):
                compartments = oci.pagination.list_call_get_all_results(identity.list_compartments, root,
                                                                       compartment_id_in_subtree=True, access_level="ACCESSIBLE").data
            else:
                compartments = []
                pending = [root]
                while pending:
                    parent = pending.pop()
                    children_of_parent = oci.pagination.list_call_get_all_results(
                        identity.list_compartments, parent, access_level="ACCESSIBLE", lifecycle_state="ACTIVE").data
                    compartments.extend(children_of_parent)
                    pending.extend(child.id for child in children_of_parent)
            lookup = build_compartment_paths(root, compartments)
            if len(lookup) < 2:
                raise ValueError("No complete child compartment paths were returned")
            if tenant == current["tenancy"]:
                if root not in primary:
                    raise ValueError("The existing lookup is missing the primary refresh root")
                prefix = primary[root]
                lookup = {identifier: [*prefix, *chain] for identifier, chain in lookup.items()}
        except (oci.exceptions.ServiceError, ValueError):
            LOG.exception("Could not refresh compartment paths for %s", tenant)
            continue
        if tenant == current["tenancy"]:
            primary = {**primary, **lookup}
        else:
            children[tenant] = {**children.get(tenant, {}), **lookup}
        refreshed[tenant] = len(lookup) - 1
    result = current | {"paths": primary, "childTenancies": children}
    if result != current or not etag:
        store.put_object(namespace, bucket, COMPARTMENT_LOOKUP, json.dumps(result, separators=(",", ":")).encode(),
                         content_type="application/json", **({"if_match": etag} if etag else {"if_none_match": "*"}))
    return result, refreshed


def parse_filters(url, filter_header):
    query = {key: values[0] if len(values) == 1 else values for key, values in parse_qs(url.query).items()}
    if isinstance(filter_header, list):
        if len(filter_header) != 1:
            raise InvalidRequest("Invalid filters.")
        filter_header = filter_header[0]
    if not isinstance(filter_header, str):
        raise InvalidRequest("Invalid filters.")
    if filter_header:
        try:
            supplied = json.loads(unquote(filter_header))
        except ValueError as error:
            raise InvalidRequest("Invalid filters.") from error
        if not isinstance(supplied, dict):
            raise InvalidRequest("Invalid filters.")
        query.update(supplied)
    multi_select = {"tenancy", "compartment", "region", "service", "resource"}
    if any(not isinstance(value, str)
           and (key not in multi_select or not isinstance(value, list)
                or any(not isinstance(item, str) for item in value))
           for key, value in query.items()):
        raise InvalidRequest("Invalid filters.")
    if not all(isinstance(query.get(key), str) for key in ("from", "to")):
        raise InvalidRequest("Select a start and end date.")
    if query.get("currency") and not re.fullmatch(r"[A-Z]{3}", query["currency"]):
        raise InvalidRequest("Choose a valid currency.")
    if "resourceOcid" in query:
        resource_ocid = query["resourceOcid"].strip()
        if resource_ocid and (len(resource_ocid) > 512 or not RESOURCE_OCID.fullmatch(resource_ocid)):
            raise InvalidRequest("Enter a valid resource OCID.")
        query["resourceOcid"] = resource_ocid
    if any(key in query for key in ("tagNamespace", "tagName", "tagValue")):
        for key in ("tagNamespace", "tagName"):
            value = query.get(key, "").strip()
            if not value or len(value) > 100 or "." in value:
                raise InvalidRequest("Enter a defined tag namespace and name.")
            query[key] = value
        if query["tagNamespace"].casefold() == "null" or "tagValue" not in query or len(query["tagValue"]) > 512:
            raise InvalidRequest("Enter a valid defined tag namespace, name, and value.")
    try:
        return query, select_days(query["from"], query["to"])
    except ValueError as error:
        raise InvalidRequest(f"Choose a valid date range of up to {MAX_REPORT_DAYS} days.") from error


def load_charge_days(days):
    if not days:
        return {}
    clients()
    with ThreadPoolExecutor(max_workers=3) as pool:
        return dict(zip(days, pool.map(query_day, days)))


def charge_week(day):
    return (date.fromisoformat(day).toordinal() - 1) // 7


def rolling_key(week):
    return f"{ROLLING_PREFIX}/{week % ROLLING_SLOTS:02d}.json.gz"


def charge_view(packed):
    blocks, latest = packed
    return chain.from_iterable(map(unpack, blocks)) if blocks else (), latest


def read_rolling_week(week, with_timestamp=False):
    def load():
        store, _ = clients()
        with store.get_object(os.environ["FINOPS_NAMESPACE"], os.environ["FINOPS_WEB_BUCKET"],
                              rolling_key(week), retry_strategy=SNAPSHOT_RETRY).data as raw:
            with gzip.GzipFile(fileobj=raw.raw) as decoded:
                info = json.load(decoded)
        if (not isinstance(info, dict) or not isinstance(info.get("days"), dict)
                or not isinstance(info.get("week"), int) or info.get("format") != ROLLING_FORMAT):
            raise ValueError("Invalid rolling charge cache")
        return info

    slot = ROLLING_CACHE[week % ROLLING_SLOTS]
    info = slot.read(load)
    if info is None or info["week"] != week:
        start = date.fromordinal(week * 7 + 1)
        detail = slot.last_error or "The stored partition does not cover this week."
        raise RollingCacheUnavailable(f"The saved cost data for the week of {start.isoformat()} could not be loaded. {detail}")
    return (info["days"], info.get("generatedAt", "")) if with_timestamp else info["days"]


def load_dashboard_days(days, today, revisions=None):
    if revisions:
        # Reuse immutable historical partitions. Refresh imported days independently.
        current = {day for day in days if day in revisions}
        if os.environ.get("FINOPS_CHARGE_STORAGE") != "nosql":
            cutoff = (today - timedelta(days=ROLLING_DAYS - 1)).isoformat()
            for week, group in groupby([d for d in days if d in current and cutoff <= d <= today.isoformat()], key=charge_week):
                try:
                    cached, generated = read_rolling_week(week, with_timestamp=True)
                except RollingCacheUnavailable:
                    continue
                for day in group:
                    if day in cached and generated > revisions[day][0]:
                        current.remove(day)
        changed = sorted(current)
        others = [day for day in days if day not in current]
        with ThreadPoolExecutor(max_workers=3) as pool:
            fresh = dict(zip(changed, pool.map(lambda day: query_day(day, revisions[day]), changed)))
        return (load_dashboard_days(others, today) if others else {}) | fresh
    end = today.isoformat()
    future = {day: ((), "") for day in days if day > end}
    if os.environ.get("FINOPS_CHARGE_STORAGE") == "nosql":
        return load_charge_days([day for day in days if day <= end]) | future
    cutoff = (today - timedelta(days=ROLLING_DAYS - 1)).isoformat()
    older = [day for day in days if day < cutoff]
    recent = [day for day in days if cutoff <= day <= end]
    weeks = {week: list(group) for week, group in groupby(recent, key=charge_week)}
    daily = {}
    if weeks:
        with ThreadPoolExecutor(max_workers=min(8, len(weeks))) as pool:
            for wanted, cached in zip(weeks.values(), pool.map(read_rolling_week, weeks)):
                for day in wanted:
                    if day not in cached:
                        raise RollingCacheUnavailable(f"Missing rolling cache for {day}")
                    daily[day] = charge_view(cached[day])
    if older:
        daily.update(load_charge_days(older))
    return daily | future


def dashboard_snapshot(query, days):
    today = datetime.now(UTC).date()
    if (query.get("snapshot") != "1" or len(days) not in SNAPSHOT_WINDOWS
            or days[-1] != today.isoformat()
            or any(value for key, value in query.items() if key not in {"from", "to", "snapshot"})):
        return None
    def load():
        store, _ = clients()
        with store.get_object(os.environ["FINOPS_NAMESPACE"], os.environ["FINOPS_WEB_BUCKET"],
                              f"{SNAPSHOT_PREFIX}/{len(days)}.json",
                              retry_strategy=SNAPSHOT_RETRY).data as raw:
            saved = json.load(raw.raw)
        if (not isinstance(saved, dict) or not isinstance(saved.get("result"), dict)
                or not isinstance(saved.get("generatedAt"), str)):
            raise ValueError("Invalid dashboard snapshot")
        stamp = datetime.fromisoformat(saved["generatedAt"])
        if stamp.tzinfo is None:
            raise ValueError("Missing dashboard snapshot timezone")
        return saved, stamp.astimezone(UTC)

    slot = DASHBOARD_CACHE[len(days)]
    cached = slot.read(load)
    if cached is None:
        if os.environ.get("FINOPS_MANAGED_CACHE") == "1":
            raise RollingCacheUnavailable(f"The daily cache job has not published a readable {len(days)}-day dashboard. "
                                          + slot.last_error)
        return None
    saved, stamp = cached
    saved_end = stamp.date()
    saved_start = saved_end - timedelta(days=len(days) - 1)
    if (saved.get("from") != saved_start.isoformat() or saved.get("to") != saved_end.isoformat()
            or stamp > datetime.now(UTC)):
        return None
    return saved["result"] | {"snapshotAsOf": stamp.isoformat(), "snapshotFrom": saved["from"],
                              "snapshotTo": saved["to"]}


def refresh_dashboard_snapshots(ctx):
    now = datetime.now(UTC)
    end = now.date()
    start = end - timedelta(days=ROLLING_DAYS - 1)
    days = select_days(start.isoformat(), end.isoformat())
    refreshed_paths, refreshed_budgets = {}, {}
    try:
        paths, refreshed_paths = refresh_compartment_lookup()
    except (oci.exceptions.ServiceError, ValueError):
        LOG.exception("Compartment refresh failed; using the last published lookup")
        paths = get_compartment_paths()
    try:
        child_snapshots, refreshed_budgets = refresh_child_budgets()
    except (oci.exceptions.ServiceError, ValueError):
        LOG.exception("Child budget refresh failed; using the last published budgets")
        child_snapshots = None
    missing = []
    for label, setting, refreshed in [
        ("compartment paths", "FINOPS_COMPARTMENT_TENANCIES", refreshed_paths),
        ("budgets", "FINOPS_BUDGET_TENANCIES", refreshed_budgets),
    ]:
        for tenant in sorted(set(json.loads(os.environ.get(setting, "{}"))) - refreshed.keys()):
            missing.append(f"{label} for {tenant}")

    def completed(rolling_days):
        if missing:
            raise RuntimeError("Cost snapshots were saved, but the following lookups failed to refresh: "
                               + ", ".join(missing))
        return json_reply(ctx, {"written": list(SNAPSHOT_WINDOWS), "rollingDays": rolling_days,
                                "generatedAt": now.isoformat()})

    if os.environ.get("FINOPS_CHARGE_STORAGE") == "nosql":
        write_dashboard_presets(now, paths, load_charge_days, child_snapshots=child_snapshots)
        write_service_anomalies(end, paths, load_charge_days)
        return completed(0)
    tomorrow = (end + timedelta(days=1)).isoformat()
    recent = set(days[-max(SNAPSHOT_WINDOWS):])
    preset_inputs = {}
    store, _ = clients()
    namespace, bucket = os.environ["FINOPS_NAMESPACE"], os.environ["FINOPS_WEB_BUCKET"]
    priced_days = import_revisions(days, "priced:") if os.environ.get("FINOPS_PREFER_PRICED_FEED") else {}

    def build_day(day):
        blocks, latest = query_charge_blocks(day, period_prefix="priced:" if day in priced_days else None)
        return compact_charge_blocks(blocks), latest

    with ThreadPoolExecutor(max_workers=3) as pool:
        for week, group in groupby([*days, tomorrow], key=charge_week):
            week_days = list(group)
            actual = [day for day in week_days if day != tomorrow]
            packed = dict(zip(actual, pool.map(build_day, actual)))
            preset_inputs.update((day, value) for day, value in packed.items() if day in recent)
            if tomorrow in week_days:
                packed[tomorrow] = ([], "")
            payload = {"week": week, "format": ROLLING_FORMAT, "generatedAt": now.isoformat(), "days": packed}
            body = gzip.compress(json.dumps(payload, separators=(",", ":")).encode(), compresslevel=1)
            store.put_object(namespace, bucket, rolling_key(week), body,
                             content_type="application/gzip", retry_strategy=SNAPSHOT_RETRY)

    write_dashboard_presets(now, paths, lambda window: {day: charge_view(preset_inputs[day]) for day in window},
                            child_snapshots=child_snapshots)
    write_service_anomalies(now.date(), paths, lambda window: {day: charge_view(preset_inputs[day]) for day in window})
    return completed(len(days))


def write_service_anomalies(today, paths, read_days):
    days = [(today - timedelta(days=offset)).isoformat() for offset in range(9, 1, -1)]
    daily = read_days(days)
    summaries = {day:service_spend(daily[day][0]) for day in days if daily[day][1]}
    compared = [(old, day) for old, day in zip(days, days[1:]) if old in summaries and day in summaries]
    by_day = {day: service_anomalies(summaries[old], summaries[day], old, day, paths)
              for old, day in reversed(compared)}
    data = {"items":[item for items in by_day.values() for item in items],
            "latestComparedDay":compared[-1][1] if compared else None}
    store, _ = clients()
    location = os.environ["FINOPS_NAMESPACE"], os.environ["FINOPS_WEB_BUCKET"]
    def save(name, document):
        store.put_object(*location, name, gzip.compress(json.dumps(document, separators=(",", ":")).encode()),
                         content_type="application/gzip", retry_strategy=SNAPSHOT_RETRY)
    for day, items in by_day.items():
        save(f"{SERVICE_ANOMALY_PREFIX}/{day}.json.gz", {"day":day, "items":items})
    save(SERVICE_ANOMALY_LOG, data)
    return data


def service_cost_anomalies():
    store, _ = clients()
    try:
        with store.get_object(os.environ["FINOPS_NAMESPACE"], os.environ["FINOPS_WEB_BUCKET"],
                              SERVICE_ANOMALY_LOG, retry_strategy=SNAPSHOT_RETRY).data as raw:
            with gzip.GzipFile(fileobj=raw.raw) as decoded:
                return json.load(decoded)
    except oci.exceptions.ServiceError as exc:
        if exc.status != 404:
            raise
        return {"items":[], "latestComparedDay":None}


def write_dashboard_presets(now, paths, read_days, *, child_snapshots=None):
    store, _ = clients()
    namespace, bucket = os.environ["FINOPS_NAMESPACE"], os.environ["FINOPS_WEB_BUCKET"]
    end = now.date()
    budgets = get_budgets(child_snapshots)
    presets = {}
    for count in SNAPSHOT_WINDOWS:
        window = select_days((end - timedelta(days=count - 1)).isoformat(), end.isoformat())
        daily = read_days(window)
        payload = {"from": window[0], "to": window[-1], "generatedAt": now.isoformat(),
                   "result": dashboard(window, {}, daily, budgets, paths)}
        if not payload["result"]["availableDays"]:
            raise RollingCacheUnavailable(f"No billing reports were available for the {count}-day preset. "
                                          "Previously saved dashboard presets were retained.")
        presets[count] = payload
    for count, payload in presets.items():
        store.put_object(namespace, bucket,
                         f"{SNAPSHOT_PREFIX}/{count}.json", json.dumps(payload, separators=(",", ":")).encode(),
                         content_type="application/json")


def refresh_dashboard_hierarchy(ctx):
    paths, refreshed = refresh_compartment_lookup()
    if not refreshed:
        return json_reply(ctx, {"refreshedTenancies": {}, "written": []}, 503)
    now = datetime.now(UTC)
    write_dashboard_presets(now, paths, lambda window: load_dashboard_days(window, now.date()))
    return json_reply(ctx, {"refreshedTenancies": refreshed, "written": list(SNAPSHOT_WINDOWS)})


def refresh_dashboard_budgets(ctx):
    snapshots, refreshed = refresh_child_budgets()
    if not refreshed:
        return json_reply(ctx, {"refreshedBudgets": {}, "written": []}, 503)
    now = datetime.now(UTC)
    write_dashboard_presets(now, get_compartment_paths(), lambda window: load_dashboard_days(window, now.date()),
                            child_snapshots=snapshots)
    return json_reply(ctx, {"refreshedBudgets": refreshed, "written": list(SNAPSHOT_WINDOWS)})


SPIKE_CACHE = SnapshotCache("daily USD cost comparison", None, ttl=300)


COMPUTE_SPIKES = SnapshotCache("daily instance cost comparison", [], ttl=300)


def compute_cost_spikes():
    from guard.high_risk_items import compute_items, review_version
    today = datetime.now(UTC).date()
    days = [(today - timedelta(days=n)).isoformat() for n in (3,2)]
    def load():
        items = compute_items(load_dashboard_days(days,today), *days)
        return [dict(item, version=review_version(item)) for item in items]
    return [item for item in COMPUTE_SPIKES.read(load) if item["created"] == days[1]]


def daily_cost_spike():
    from decimal import Decimal
    today = datetime.now(UTC).date()
    # Match the email alert's two-day publishing allowance.
    days = [(today - timedelta(days=n)).isoformat() for n in (3, 2)]
    def compare():
        charges = load_dashboard_days(days, today)
        totals = []
        for day in days:
            amounts = (Decimal(str(row[-1])) for row in charges[day][0] if row[3] == "USD")
            first = next(amounts, None)
            if first is None:
                return None
            totals.append(sum(amounts, first))
        delta = totals[1] - totals[0]
        if delta > Decimal("50"):
            return {"day": days[1], "previous_day": days[0], "previous": str(totals[0]),
                    "current": str(totals[1]), "increase": str(delta)}
    result = SPIKE_CACHE.read(compare)
    return result if result and result["day"] == days[1] else None


def dashboard_data(url, filter_header):
    query, days = parse_filters(url, filter_header)
    direct = os.environ.get("FINOPS_PERIOD_PREFIX") == "priced:" and os.environ.get("FINOPS_MANAGED_CACHE") != "1"
    if os.environ.get("FINOPS_WEB_BUCKET") and not direct:
        cached = dashboard_snapshot(query, days)
        if cached is not None:
            return cached
    revisions = import_revisions(days)
    priced_mode = os.environ.get("FINOPS_PREFER_PRICED_FEED")
    priced = import_revisions(days, "priced:") if priced_mode in ("1", "recent") else {}
    if priced_mode == "recent" and priced:
        # Keep multi-day requests bounded by serving the latest imported billing day
        # directly. Other days use the rolling cache until priced projections exist.
        newest = max(priced)
        priced = {newest: priced[newest]}
        revisions = {}
    token = json.dumps(sorted((revisions | {day: (*revision, "priced:") for day, revision in priced.items()}).items()),
                       separators=(",", ":"))
    if query.pop("importRevisionOnly", "") == "1":
        return {"importRevision": token}
    def result(value):
        return {**value, "importRevision": token} if os.environ.get("FINOPS_IMPORT_CACHE") == "1" else value
    advanced_lookup = query.get("resourceOcid") or query.get("tagNamespace")
    if query.get("storageOcids"):
        instance = query.pop("resourceOcid", "")
        disks = query.pop("storageOcids").split(",")
        if (not instance.startswith("ocid1.instance.") or len(disks) > 128 or
                any(not d.startswith(("ocid1.volume.", "ocid1.bootvolume.")) or len(d) > 512
                    or not RESOURCE_OCID.fullmatch(d) for d in disks)):
            raise InvalidRequest("Invalid storage identifiers.")
        query["resource"] = [instance, *disks]
    budgets = {"rows": [], "asOf": None} if advanced_lookup or direct else get_budgets()
    paths = {} if direct else get_compartment_paths()
    if len(days) == 1 and query.get("hourly") == "1":
        hourly = hourly_spend(days[0], query, paths, budgets, period_prefix="priced:" if days[0] in priced else None)
        if hourly:
            return result(hourly)
    standard = [day for day in days if day not in priced]
    standard_revisions = {day: revisions[day] for day in standard if day in revisions}
    daily = load_dashboard_days(standard, datetime.now(UTC).date(), standard_revisions) if standard else {}
    if priced:
        with ThreadPoolExecutor(max_workers=3) as pool:
            daily.update(zip(priced, pool.map(lambda day: query_day(day, priced[day], period_prefix="priced:"), priced)))
    return result(dashboard(days, query, daily, budgets, paths))


def api(ctx):
    if __package__:
        from .auth import dashboard_access, https_origin, sso_config
    else:
        from auth import dashboard_access, https_origin, sso_config
    url = urlsplit(ctx.RequestURL())
    request_path = url.path.rstrip("/")
    if request_path.endswith("/api/dashboard"):
        headers = {key.lower(): value for key, value in ctx.HTTPHeaders().items()}
        gateway_token = headers.get("x-finops-gateway-token", "")
        if isinstance(gateway_token, list) and len(gateway_token) == 1:
            gateway_token = gateway_token[0]
        header = headers.get("authorization", "")
        if isinstance(header, list) and len(header) == 1:
            header = header[0]
        expected = os.environ.get("FINOPS_TOKEN_SHA256", "")
        bootstrap = expected and not os.environ.get("FINOPS_SSO")
        scheme, _, token = header.partition(" ") if isinstance(header, str) else ("", "", "")
        if gateway_token:
            status = dashboard_access(gateway_token, gateway_session=True) if isinstance(gateway_token, str) else 401
        elif scheme.lower() != "bearer" or not token:
            status = 401
        # The bootstrap token is for pre-SSO setups and cannot bypass an active OIDC configuration.
        elif bootstrap:
            digest = hashlib.sha256(token.encode()).hexdigest()
            status = 200 if hmac.compare_digest(expected, digest) else 401
        else:
            status = dashboard_access(token)
        if status == 401:
            return json_reply(ctx, {"error": "Sign in to view dashboard data."}, 401)
        if status != 200:
            return json_reply(ctx, {"error": "This sign-in is not authorized to view dashboard data."}, status)
        return json_reply(ctx, dashboard_data(url, headers.get("x-finops-filters", "")))

    parts = request_path.split("/assets/", 1)
    if len(parts) == 2:
        asset = "assets/" + parts[1]
    elif request_path.endswith("/auth-config.json") and os.environ.get("FINOPS_SSO"):
        return json_reply(ctx, sso_config(required=True))
    elif request_path.endswith("/finops") or not request_path:
        asset = "index.html"
    else:
        return json_reply(ctx, {"error": "Not found."}, 404)
    if not ASSET.fullmatch(asset):
        return json_reply(ctx, {"error": "Not found."}, 404)
    store, _ = clients()
    item = store.get_object(os.environ["FINOPS_NAMESPACE"], os.environ["FINOPS_WEB_BUCKET"], asset)
    content_type = {"html": "text/html; charset=utf-8", "js": "text/javascript; charset=utf-8",
                    "css": "text/css; charset=utf-8"}[asset.rsplit(".", 1)[-1]]
    with item.data as raw:
        body = raw.raw.read().decode("utf-8")
    authority = sso_config().get("authority")
    connect = "connect-src 'self'" + (" " + https_origin(authority) if authority else "")
    return response.Response(ctx, response_data=body, headers={
        "Content-Type": content_type, "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": (f"default-src 'self'; {connect}; style-src 'self' 'unsafe-inline'; "
                                    "img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
        "Cache-Control": "no-cache" if asset == "index.html" else "public, max-age=86400",
    })


def handler(ctx, data: io.BytesIO = None):
    mode = os.environ.get("FINOPS_MODE")
    is_ingest = mode == "INGEST"
    try:
        if mode == "CACHE":
            if data and data.getvalue() == b'{"operation":"refresh-service-anomalies"}':
                today = datetime.now(UTC).date()
                result = write_service_anomalies(today, get_compartment_paths(), lambda days: load_dashboard_days(days, today))
                return json_reply(ctx, {"logged":len(result["items"]), "latestComparedDay":result["latestComparedDay"]})
            if data and data.getvalue() == b'{"operation":"refresh-compartment-paths"}':
                return refresh_dashboard_hierarchy(ctx)
            if data and data.getvalue() == b'{"operation":"refresh-child-budgets"}':
                return refresh_dashboard_budgets(ctx)
            return refresh_dashboard_snapshots(ctx)
        if mode == "ALERT":
            dry_run = bool(data and data.getvalue() == b'{"operation":"dry-run"}')
            return json_reply(ctx, alert_run(dry_run=dry_run))
        if is_ingest:
            try:
                event = json.loads(data.getvalue()) if data else None
            except ValueError as error:
                raise InvalidRequest("Invalid report event.") from error
            if not isinstance(event, dict):
                raise InvalidRequest("Invalid report event.")
            return ingest(ctx, event)
        return api(ctx)
    except oci.exceptions.ServiceError as error:
        LOG.exception("FinOps OCI operation failed")
        if mode == "CACHE":
            raise
        if is_ingest:
            return json_reply(ctx, {"error": "OCI operation failed", "status": error.status,
                                    "code": error.code, "operation": error.operation_name}, 500)
        return json_reply(ctx, {"error": "The cost service could not complete this request."}, 500)
    except InvalidRequest as error:
        return json_reply(ctx, {"error": str(error)}, 400)
    except RollingCacheUnavailable:
        LOG.exception("Rolling charge cache unavailable")
        if mode == "CACHE":
            raise
        return json_reply(ctx, {"error": "Some cached cost data is temporarily unavailable. Try again shortly."}, 503)
    except Exception as error:
        LOG.exception("FinOps request failed")
        if mode == "CACHE":
            raise
        if is_ingest:
            return json_reply(ctx, {"error": "Ingestion failed", "type": type(error).__name__}, 500)
        return json_reply(ctx, {"error": "The cost service could not complete this request."}, 500)
