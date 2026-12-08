"""Queryable list records for the parallel NoSQL deployment."""

import hashlib
import json
from datetime import date, datetime, time, timedelta, timezone

from oci.nosql.models import QueryDetails

from .changes import parse_ts

REVERSE_EPOCH_MS = 253402300799999
INLINE_BYTES = 32_000


def key(value):
    return hashlib.sha256(str(value).encode()).hexdigest()[:32] if value else ""


def projection(name, body):
    stream, _, suffix = name.partition("/")
    if stream not in ("activity", "changes") or not suffix.endswith(".json"):
        return None
    record = json.loads(body)
    if not isinstance(record, dict):
        return None
    timestamp = parse_ts(record.get("event_time") or record.get("changed_at") or record.get("detected_at"))
    # Older attribution records may use a historical key but carry no event timestamp.
    if timestamp is None:
        import re
        date_key = re.search(r"dt=(\d{4}-\d{2}-\d{2})", name)
        timestamp = parse_ts(date_key[1]) if date_key else datetime(1970, 1, 1, tzinfo=timezone.utc)
    resource = record.get("resource") or {}
    actor = record.get("actor") or {}
    return {
        "record_key": key(name),
        "stream": stream,
        "reverse_time": REVERSE_EPOCH_MS - int(timestamp.timestamp() * 1000),
        "event_time": timestamp.isoformat(),
        "resource_key": key(resource.get("id") or record.get("resource_id")),
        "compartment_key": key(resource.get("compartment_id") or record.get("compartment_id")
                               or record.get("compartment_path")),
        "actor_key": key(actor.get("principal_id") or str(actor.get("principal_name") or "").lower()),
        "category": str(record.get("base_category") or record.get("category") or "")[:40],
        "source_name": name,
        "record": record if len(body.encode() if isinstance(body, str) else body) <= INLINE_BYTES else None,
    }


def _query_page(client, table, compartment, stream, token, limit, day=None):
    variables = {"$stream": stream}
    declaration = "$stream STRING;"
    condition = "stream = $stream"
    if day is not None:
        midnight = datetime.combine(day, time.min, timezone.utc)
        variables["$oldest"] = REVERSE_EPOCH_MS - int(midnight.timestamp() * 1000)
        variables["$newest"] = variables["$oldest"] - 86_400_000
        declaration += " $oldest LONG; $newest LONG;"
        condition += " AND reverse_time > $newest AND reverse_time <= $oldest"
    query = QueryDetails(
        statement=(f"DECLARE {declaration} SELECT /*+ FORCE_INDEX({table} stream_time) */ "
                   f"source_name, record, reverse_time FROM {table} WHERE {condition}"),
        compartment_id=compartment, variables=variables, consistency="EVENTUAL", max_read_in_k_bs=512
    )
    response = client.query(query, limit=limit, **({"page": token} if token else {}))
    return response.data.items, response.headers.get("opc-next-page")


def page(client, table, compartment, stream, days, token, limit):
    if not table.replace("_", "").isalnum() or stream not in ("activity", "changes"):
        raise ValueError("Invalid indexed history stream.")
    limit = min(limit, 50)
    if stream != "activity" or days is None:
        return _query_page(client, table, compartment, stream, token, limit)

    # The REST API cannot ORDER BY across shards. Finish one UTC day before opening an older one.
    today = datetime.now(timezone.utc).date()
    cutoff = today - timedelta(days=max(days, 30) - 1)
    marker, sep, continuation = token.partition("|")
    if token and not sep:
        raise ValueError("Invalid Activity day cursor.")
    day = date.fromisoformat(marker) if marker else today
    if not cutoff <= day <= today:
        raise ValueError("Invalid Activity day in cursor.")
    rows = []
    for _ in range(6):
        batch, continuation = _query_page(client, table, compartment, stream, continuation, limit - len(rows), day)
        rows.extend(sorted(batch, key=lambda row: row["reverse_time"]))
        if continuation:
            return rows, f"{day}|{continuation}"
        day -= timedelta(days=1)
        if day < cutoff:
            return rows, None
        if len(rows) == limit:
            break
    return rows, f"{day}|"
