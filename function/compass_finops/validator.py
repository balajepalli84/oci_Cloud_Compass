"""Hourly probes of the persisted FinOps read path. Never rebuild customer data."""
import gzip
import json
import logging
import os
import time
from datetime import UTC, date, datetime, timedelta

import oci

from . import func as cost

REPORT = "validator/finops-health.json"
LOG = logging.getLogger(__name__)


def read_report():
    storage, _ = cost.clients()
    try:
        result = storage.get_object(os.environ["FINOPS_NAMESPACE"], os.environ["VALIDATOR_REPORT_BUCKET"], REPORT)
    except oci.exceptions.ServiceError as exc:
        if exc.status == 404 and exc.code == "ObjectNotFound":
            return {"lastRun": None, "errors": []}, None
        raise
    return json.loads(result.data.content), result.headers["etag"]


def publish(at, errors, checks=None):
    storage, _ = cost.clients()
    for attempt in range(3):
        report, etag = read_report()
        history = [item for item in report["errors"] if item["at"] != at]
        updated = {"lastRun": max(at, report.get("lastRun") or at),
                   "errors": sorted(history + errors, key=lambda item: item["at"], reverse=True)[:200]}
        if updated["lastRun"] == at:
            updated["checks"] = checks or {}
            for label, result in updated["checks"].items():
                previous = report.get("checks", {}).get(label, {}).get("lastSuccess")
                if previous and not result.get("lastSuccess"):
                    result["lastSuccess"] = previous
        else:
            updated["checks"] = report.get("checks", {})
        try:
            storage.put_object(os.environ["FINOPS_NAMESPACE"], os.environ["VALIDATOR_REPORT_BUCKET"],
                               REPORT, json.dumps(updated).encode(), content_type="application/json",
                               **({"if_match": etag} if etag else {"if_none_match": "*"}))
            return
        except oci.exceptions.ServiceError as exc:
            if exc.status != 412 or attempt == 2:
                raise


def probe(label, check, at, errors, checks=None):
    first = None
    for attempt in range(2):
        try:
            evidence = check()
        except Exception as exc:
            reason = f"{getattr(exc, 'code', type(exc).__name__)}: {getattr(exc, 'message', str(exc))}"[:600]
            if getattr(exc, "request_id", None):
                reason += f" (request {exc.request_id})"
            LOG.warning("Validator %s attempt %s failed: %s", label, attempt + 1, reason)
            if attempt == 0 and not isinstance(exc, InvocationErrors):
                first = reason
                time.sleep(1)
                continue
            issue = dict(at=at, layer=label, first=first or reason, error=reason, recovered=False)
            if isinstance(exc, InvocationErrors):
                issue.update(events=exc.events, lastSuccess=exc.success, metric=True)
            errors.append(issue)
            if checks is not None:
                checks[label] = {"passed": False, "lastSuccess": issue.get("lastSuccess")}
        else:
            if checks is not None:
                checks[label] = {"passed": True}
                if isinstance(evidence, dict) and "lastSuccess" in evidence:
                    checks[label]["lastSuccess"] = evidence["lastSuccess"]
            if first:
                errors.append(dict(at=at, layer=label, first=first, recovered=True))
        return


class InvocationErrors(ValueError):
    """A second read of the same historical metric cannot retry an invocation."""

    def __init__(self, events, success):
        self.events = sorted(events, key=lambda event: event["at"], reverse=True)[:65]
        self.success = success
        super().__init__(", ".join(f"{e['at']}: {e['count']} {e['type']}" for e in self.events))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate():
    now = datetime.now(UTC)
    at = now.isoformat()
    due = now.replace(hour=12, minute=0, second=0, microsecond=0)
    if now < due + timedelta(minutes=25):
        due -= timedelta(days=1)
    storage, _ = cost.clients()
    location = os.environ["FINOPS_NAMESPACE"], os.environ["FINOPS_WEB_BUCKET"]
    errors = []
    checks = {}

    def inspect(label, check):
        probe(label, check, at, errors, checks)

    def document(key):
        with storage.get_object(*location, key).data as stream:
            if key.endswith(".gz"):
                with gzip.GzipFile(fileobj=stream.raw) as decoded:
                    return json.load(decoded)
            return json.load(stream.raw)

    def fresh(stamp):
        parsed = datetime.fromisoformat(stamp)
        require(due <= parsed <= now + timedelta(minutes=5), f"Unexpected refresh time {stamp}; expected since {due.isoformat()}")
        return parsed.date()

    def preset(size):
        saved = document(f"{cost.SNAPSHOT_PREFIX}/{size}.json")
        end = fresh(saved["generatedAt"])
        start = end - timedelta(days=size - 1)
        require((saved["from"], saved["to"]) == (start.isoformat(), end.isoformat()), "Incorrect dashboard date range")
        result = saved["result"]
        days = result["availableDays"]
        require(isinstance(days, list) and days and all(saved["from"] <= day <= saved["to"] for day in days),
                "Missing or invalid billing dates")
        require(isinstance(result["budgets"], list), "Invalid dashboard budgets")
        fresh(result["budgetAsOf"])
        return {"lastSuccess": saved["generatedAt"]}

    def budgets():
        data = document(cost.CHILD_BUDGET_LOOKUP)
        primary = data[os.environ["FINOPS_PRIMARY_TENANCY"]]
        require(isinstance(primary["rows"], list), "Invalid primary budget rows")
        fresh(primary["asOf"])

    def markers():
        days = [(now.date() - timedelta(days=n)).isoformat() for n in reversed(range(cost.ROLLING_DAYS))]
        revisions = cost.import_revisions(days, "priced:")
        require(revisions, "No priced import markers")
        stamp = max(datetime.fromisoformat(value[0]) for value in revisions.values())
        require(now - stamp <= timedelta(hours=6), f"Latest priced import was {stamp.isoformat()}")
        day = max(revisions)
        _, db = cost.clients()
        key = ["period:priced:" + day, "fileKey:" + revisions[day][1], "chunk:0"]
        row = db.get_row(cost.TABLE, key, compartment_id=os.environ["FINOPS_COMPARTMENT"], consistency="ABSOLUTE").data.value
        require(row and cost.unpack(row["payload"]), f"No readable priced charges for {day}")
        return {"lastSuccess": stamp.isoformat()}

    def rolling(week):
        saved = document(cost.rolling_key(week))
        end = fresh(saved["generatedAt"])
        require(saved["format"] == cost.ROLLING_FORMAT and saved["week"] == week, "Unexpected rolling partition")
        for n in range(-1, cost.ROLLING_DAYS):
            day = (end - timedelta(days=n)).isoformat()
            if cost.charge_week(day) == week:
                blocks, _ = saved["days"][day]
                require(isinstance(blocks, list), f"Invalid charge blocks for {day}")
                if blocks:
                    require(isinstance(cost.unpack(blocks[0]), list), f"Unreadable rolling charges for {day}")

    def anomalies():
        items = document(cost.SERVICE_ANOMALY_LOG)
        require(isinstance(items["items"], list), "Invalid service anomaly list")
        key = cost.SERVICE_ANOMALY_LOG
        from email.utils import parsedate_to_datetime
        fresh(parsedate_to_datetime(storage.head_object(*location, key).headers["last-modified"]).isoformat())

    def invocations(function_id):
        client = oci.monitoring.MonitoringClient({}, signer=oci.auth.signers.get_resource_principals_signer())
        problems = []
        success = None
        for category in ("Error", "Throttled", "Success"):
            query = f'FunctionResponseCount[1m]{{resourceId = "{function_id}", responseType = "{category}"}}.sum()'
            details = oci.monitoring.models.SummarizeMetricsDataDetails(
                namespace="oci_faas", query=query, start_time=now-timedelta(hours=1, minutes=5), end_time=now)
            series = client.summarize_metrics_data(os.environ["VALIDATOR_APP_COMPARTMENT"], details).data
            for metric in series:
                dimensions = {k.lower(): v for k, v in (metric.dimensions or {}).items()}
                for point in metric.aggregated_datapoints:
                    if not point.value:
                        continue
                    stamp = point.timestamp.isoformat()
                    if category == "Success":
                        success = max(success or stamp, stamp)
                    else:
                        problems.append({"at": stamp, "count": int(point.value), "type": category,
                                         "code": str(dimensions.get("errorcode") or "")[:120],
                                         "message": str(dimensions.get("errormessage") or "")[:300]})
        if problems:
            raise InvocationErrors(problems, success)
        return {"lastSuccess": success}

    inspect("Priced import markers", markers)
    inspect("Compartment paths", lambda: cost.read_compartment_lookup(storage, *location))
    inspect("Compartment budgets", budgets)
    for size in cost.SNAPSHOT_WINDOWS:
        inspect(f"{size}-day dashboard", lambda: preset(size))
    if os.environ.get("FINOPS_CHARGE_STORAGE") != "nosql":
        # During the morning grace period a fresh build may already have replaced yesterday's slots.
        try:
            end = date.fromisoformat(document(f"{cost.SNAPSHOT_PREFIX}/7.json")["to"])
            end = min(now.date(), max(due.date(), end))
        except Exception:
            end = due.date()
        weeks = {cost.charge_week((end - timedelta(days=n)).isoformat()) for n in range(-1, cost.ROLLING_DAYS)}
        for week in sorted(weeks):
            inspect(f"Rolling week {week}", lambda: rolling(week))
    inspect("Service cost anomalies", anomalies)
    for name, function_id in json.loads(os.environ["VALIDATOR_FUNCTIONS"]).items():
        inspect(name + " invocation errors", lambda: invocations(function_id))
    publish(at, errors, checks)
    if any(not issue["recovered"] for issue in errors):
        raise RuntimeError("See Health & Operations in Admin for checks that need attention.")
    return {"lastRun": at, "recovered": len(errors)}
