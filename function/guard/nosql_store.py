"""Private NoSQL storage for the scanners and dashboard."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import os
import uuid
import zlib
from copy import copy
from datetime import date, datetime, timedelta, timezone

import oci
from oci.nosql.models import QueryDetails, UpdateRowDetails

CHUNK = 240_000
DATED_DOCUMENT = re.compile(r"(?:findings|activity)/dt=(\d{4}-\d\d-\d\d)/")
RESOURCE_OCID = re.compile(r"ocid1\.[A-Za-z0-9._-]{1,600}")
NOSQL_RETRY = oci.retry.RetryStrategyBuilder(
    max_attempts=18, total_elapsed_time_seconds=90,
    retry_base_sleep_time_seconds=2, retry_max_wait_between_calls_seconds=8,
    # Keep 429 retries spread out even after the exponential delay reaches the cap.
    backoff_type=oci.retry.BACKOFF_FULL_JITTER_EQUAL_ON_THROTTLE_VALUE,
    service_error_retry_config={404: ["NotAuthorizedOrNotFound"], 409: ["IncorrectState"], 429: []},
).get_retry_strategy()


def resource_key(resource_id):
    # OCI secondary index keys are limited to 64 bytes.
    return hashlib.sha256(resource_id.encode()).hexdigest()[:32]


def resource_metadata(name, raw):
    """Index the observation or event date and every resource covered by the document."""
    partition = DATED_DOCUMENT.match(name)
    if not partition and not name.startswith("changes/"):
        return {}
    records = []
    for line in (raw.splitlines() if name.startswith("findings/") else (raw,)):
        try:
            item = json.loads(line)
        except (ValueError, UnicodeError):
            continue
        if isinstance(item, dict):
            records.append(item)
    event_day = partition[1] if partition else str(
        (records[0].get("changed_at") or records[0].get("detected_at") or "") if records else "")[:10]
    try:
        date.fromisoformat(event_day)
    except ValueError:
        return {}
    resources = set()
    for rec in records:
        resource = rec.get("resource")
        candidates = [rec.get("resource_id")]
        if isinstance(resource, dict):
            candidates.extend((resource.get("id"), resource.get("raw_id")))
        resources.update(value for value in candidates if isinstance(value, str) and RESOURCE_OCID.fullmatch(value))
    return {"eventday": event_day, "resourcekeys": sorted(map(resource_key, resources))}


class NoSqlStore:
    def __init__(self, ctx, table, *, compartment_id, versions=False, retention=None, activity_table=None,
                 replica_regions=(), index_ready=False, current_findings_ready=False,
                 indexed_history_table=None, indexed_history_ready=False):
        self.ctx, self.bucket = ctx, table
        self.compartment_id = compartment_id
        self.versions, self.retention = versions, retention or {}
        self.activity_table = activity_table
        self.indexed_history_table = indexed_history_table
        self.indexed_history_ready = bool(indexed_history_table and indexed_history_ready)
        self.replica_regions = frozenset(replica_regions)
        self.index_ready = index_ready
        self.current_findings_ready = current_findings_ready
        self.write_region, self.regional_prefixes = None, ()
        self.audit_write = None
        self._metadata_documents = {}

    @property
    def client(self):
        return self._client()

    def _client(self, region=None):
        from .db.backend import selected_mysql
        if selected_mysql():
            from .db.mysql_rows import Rows
            return Rows()
        return self.ctx.client(oci.nosql.NosqlClient, region, retry_strategy=NOSQL_RETRY,
                               circuit_breaker_strategy=oci.circuit_breaker.NoCircuitBreakerStrategy())

    def with_write_audit(self, callback):
        scoped = copy(self)
        scoped.audit_write = callback
        return scoped

    def in_region(self, region, prefixes):
        if not isinstance(region, str) or region not in self.replica_regions or region == self.ctx.default_region:
            return self
        scoped = copy(self)
        scoped.write_region, scoped.regional_prefixes = region, prefixes
        return scoped

    def _region(self, name):
        return self.write_region if name.startswith(self.regional_prefixes) else None

    def _table(self, name):
        prefix = os.environ.get("COMPASS_PAGE_PREFIX")
        if prefix and name.startswith("privileged-access/"):
            return prefix+"_profiles"
        return self.activity_table if self.activity_table and name.startswith("activity/") else self.bucket

    @staticmethod
    def _id(value):
        return hashlib.sha256(value.encode()).hexdigest()[:40]

    @staticmethod
    def _index(value):
        return hashlib.sha256(value.encode()).hexdigest()[:20]

    def _row(self, table, doc, part=0, region=None):
        try:
            res = self._client(region).get_row(table, [f"docid:{doc}", f"segment:{part}"],
                                      compartment_id=self.compartment_id, consistency="ABSOLUTE")
        except oci.exceptions.ServiceError as e:
            if e.status == 404 and e.code in ("RowNotFound", "NotFound"):
                return None, None
            raise
        return (res.data.value or None), res.headers.get("etag")

    def _save(self, table, row, *, option=None, etag=None, ttl=0, region=None):
        try:
            response = self._client(region).update_row(
                table, UpdateRowDetails(compartment_id=self.compartment_id, value=row, option=option, ttl=ttl or None),
                **({"if_match": etag} if etag else {}),
            )
        except oci.exceptions.ServiceError as e:
            if e.status in (409, 412) and (option or etag):
                return False
            raise
        saved = 200 <= response.status < 300
        if saved and self.audit_write:
            self.audit_write(table, region or self.ctx.default_region, row, option)
        return saved

    @staticmethod
    def _scope(name, count):
        if "/" not in name:
            return ""
        return "/".join(name.split("/")[:count]) + "/"

    def _ttl(self, name):
        return next((days for prefix, days in self.retention.items() if name.startswith(prefix)), 0)

    def _manifest(self, table, name, body, ttl, region=None):
        raw = body.encode() if isinstance(body, str) else body
        packed = zlib.compress(raw, 3)
        version = uuid.uuid4().hex
        doc = self._id(name)
        blob = self._id(f"{name}:{version}")
        parts = 0
        if len(packed) > CHUNK:
            for pos in range(0, len(packed), CHUNK):
                parts += 1
                self._save(table, {"docid": blob, "segment": parts, "content":
                                   base64.b64encode(packed[pos:pos + CHUNK]).decode()}, ttl=ttl, region=region)
            inline = None
            if region:
                blob = f"{region}:{blob}"
        else:
            inline = base64.b64encode(packed).decode()
        return {"docid": doc, "segment": 0, "kind": "object", "name": name,
                "rootkey": self._index(self._scope(name, 1)), "slicekey": self._index(self._scope(name, 2)),
                "stamp": datetime.now(timezone.utc).isoformat(), "versionid": version, "bytecount": len(raw),
                "blobid": blob, "parts": parts, "content": inline, **resource_metadata(name, raw)}

    def _content(self, table, row, region=None):
        if not row:
            return None
        if not row["parts"]:
            return zlib.decompress(base64.b64decode(row["content"]))
        origin, separator, blob = row["blobid"].partition(":")
        blob = blob if separator else origin
        chunks = []
        for part in range(1, row["parts"] + 1):
            chunk = self._row(table, blob, part, region)[0]
            # Replication can expose a manifest before its chunks reach this region.
            if not chunk and separator and origin != region and origin in self.replica_regions:
                chunk = self._row(table, blob, part, origin)[0]
            chunks.append(chunk)
        if not all(chunks):
            raise RuntimeError("NoSQL document has an unavailable data segment")
        return zlib.decompress(b"".join(base64.b64decode(chunk["content"]) for chunk in chunks))

    def get(self, name):
        return self.get_with_etag(name)[0]

    def get_with_etag(self, name):
        table = self._table(name)
        region = self._region(name)
        row, _ = self._row(table, self._id(name), region=region)
        return (self._content(table, row, region), row["versionid"]) if row else (None, None)

    def get_metadata_json(self, name):
        """Validate the live manifest on each read; reuse immutable chunks for the same version."""
        table, region = self._table(name), self._region(name)
        row, _ = self._row(table, self._id(name), region=region)
        if not row:
            self._metadata_documents.pop(name, None)
            return None
        version = row.get("versionid")
        cached = self._metadata_documents.get(name)
        if version and cached and cached[0] == version:
            return json.loads(cached[1])
        raw = self._content(table, row, region)
        if version:
            if len(self._metadata_documents) >= 2 and name not in self._metadata_documents:
                self._metadata_documents.clear()
            self._metadata_documents[name] = (version, raw)
        return json.loads(raw)

    def get_json(self, name):
        raw = self.get(name)
        return json.loads(raw) if raw is not None else None

    def put_json(self, name, obj):
        self.put(name, json.dumps(obj, default=str, separators=(",", ":")))

    def put(self, name, body, content_type="application/json"):
        if self.versions:
            for _ in range(5):
                row, _ = self._row(self._table(name), self._id(name))
                if self.put_if_match(name, body, row["versionid"]) if row else self.put_new(name, body):
                    return
            raise RuntimeError("NoSQL configuration was modified concurrently")
        table, ttl = self._table(name), self._ttl(name)
        region = self._region(name)
        self._save(table, self._manifest(table, name, body, ttl, region), ttl=ttl, region=region)

    def put_new(self, name, body, content_type="application/json"):
        table = self._table(name)
        region = self._region(name)
        if self._row(table, self._id(name), region=region)[0]:
            # An interrupted write may have persisted the immutable source before its projection.
            if self.indexed_history_table and name.startswith(("activity/", "changes/")) and name.endswith(".json"):
                self.project_history(name, self.get(name))
            return False
        ttl = self._ttl(name)
        saved = self._save(table, self._manifest(table, name, body, ttl, region), option="IF_ABSENT", ttl=ttl,
                           region=region)
        if self.indexed_history_table and name.startswith(("activity/", "changes/")) and name.endswith(".json"):
            self.project_history(name, body if saved else self.get(name))
        return saved

    def project_history(self, name, body, ttl=None):
        from .indexed_history import projection
        row = projection(name, body) if body else None
        if row is not None:
            return self._save(self.indexed_history_table, row, option="IF_ABSENT",
                              ttl=self._ttl(name) if ttl is None else ttl)
        return False

    def put_if_match(self, name, body, etag):
        table = self._table(name)
        row, version = self._row(table, self._id(name))
        if not row or not version or row["versionid"] != etag:
            return False
        if self.versions:
            previous = {**row, "docid": self._id(f"{name}/version/{etag}"), "kind": "version",
                        "rootkey": self._index(name), "slicekey": None}
            self._save(table, previous, option="IF_ABSENT")
        ttl = self._ttl(name)
        return self._save(table, self._manifest(table, name, body, ttl), option="IF_PRESENT", etag=version, ttl=ttl)

    def uri(self, name):
        return f"nosql://{self._table(name)}/{name}"

    def _query(self, table, *, conditions, variables, projection, index=None, consistency="ABSOLUTE"):
        if not table.replace("_", "").isalnum():
            raise ValueError("Invalid NoSQL table name")
        declare = " ".join(f"${key} STRING;" for key in variables)
        hint = f"/*+ FORCE_INDEX({table} {index}) */ " if index else ""
        request = QueryDetails(statement=f"DECLARE {declare} SELECT {hint}{projection} FROM {table} t WHERE {conditions}",
                               compartment_id=self.compartment_id,
                               variables={f"${key}": value for key, value in variables.items()},
                               consistency=consistency)
        page = None
        while True:
            response = self.client.query(request, **({"page": page} if page else {}))
            for item in response.data.items:
                yield item
            page = response.headers.get("opc-next-page")
            if not page:
                return

    def _list(self, prefix, projection):
        variables = {"kind": "object", "prefix": prefix}
        conditions = "kind = $kind"
        if "/" in prefix and prefix.split("/")[0]:
            variables["root"] = self._index(self._scope(prefix, 1))
            conditions += " AND rootkey = $root"
        if prefix.count("/") >= 2:
            variables["slice"] = self._index(self._scope(prefix, 2))
            conditions += " AND slicekey = $slice"
        if prefix:
            conditions += " AND starts_with(name, $prefix)"
        else:
            variables.pop("prefix")
        tables = [self._table(prefix)]
        if self.activity_table and prefix in ("", "activity"):
            tables.append(self.activity_table)
        for table in tables:
            yield from self._query(table, conditions=conditions, variables=variables, projection=projection)

    def list(self, prefix):
        return sorted(row["name"] for row in self._list(prefix, "name"))

    def iter_json_objects(self, prefix):
        table = self._table(prefix)
        for row in self._list(prefix, "name, parts, blobid, content"):
            yield row["name"], json.loads(self._content(table, row))

    def list_groups(self, prefix):
        return sorted({prefix + name[len(prefix):].split("/", 1)[0] + "/"
                       for name in self.list(prefix) if "/" in name[len(prefix):]})

    def findings_days(self, lower, ceiling):
        """Enumerate a short window without scanning the catalog of older findings."""
        count = (ceiling - lower).days + 1
        if count <= 14:
            return [f"findings/dt={ceiling - timedelta(days=i)}/" for i in range(count)]
        if not self.index_ready:
            return None
        return self.indexed_finding_days(lower, ceiling)

    def indexed_finding_days(self, lower, upper):
        if not self.index_ready:
            return None
        variables = {"lower": lower.isoformat(), "upper": upper.isoformat(), "root": self._index("findings/")}
        days = {row["eventday"] for row in self._query(
            self.bucket, conditions="eventday >= $lower AND eventday <= $upper AND rootkey = $root",
            variables=variables, projection="eventday", index="document_date", consistency="EVENTUAL")}
        return [f"findings/dt={day}/" for day in sorted(days, reverse=True)]

    def resource_documents(self, resource_id, lower, upper):
        """Yield matching document names using the resource-first index."""
        if not RESOURCE_OCID.fullmatch(resource_id):
            raise ValueError("Invalid resource OCID")
        variables = {"resource": resource_key(resource_id), "lower": lower.isoformat(), "upper": upper.isoformat()}
        conditions = "t.resourcekeys[] =any $resource AND eventday >= $lower AND eventday <= $upper AND kind = 'object'"
        for table in filter(None, (self.bucket, self.activity_table)):
            yield from (row["name"] for row in self._query(table, conditions=conditions, variables=variables,
                                                         projection="name", index="resource_date", consistency="EVENTUAL"))

    def merge_finding(self, history):
        from .current_findings import merge_states, summarize
        docid = self._id(f"current-finding/{history['key']}")
        resource = history["metadata"].get("resource_id") or ""
        # Every writer for the same regional OCID uses the same local compare-and-swap.
        parts = resource.split(".") if RESOURCE_OCID.fullmatch(resource) else []
        region_code = parts[3] if len(parts) > 3 else ""
        region = oci.regions.REGIONS_SHORT_NAMES.get(region_code, region_code)
        if region not in self.replica_regions:
            region = None
        ttl = self._ttl("findings/current")
        for _ in range(10):
            previous, etag = self._row(self.bucket, docid, region=region)
            state = json.loads(zlib.decompress(base64.b64decode(previous["blobid"]))) if previous else None
            if state and all(state["points"].get(run) == point for run, point in history["points"].items()) and all(
                    state.get("checkTimes", {}).get(run) == at for run, at in history.get("checkTimes", {}).items()):
                return
            state = merge_states(state, history)
            summary = summarize(state, ttl)
            day = summary["lastSeen"][:10]
            elapsed = (datetime.now(timezone.utc).date() - date.fromisoformat(day)).days
            if ttl and elapsed >= ttl:
                return
            row = {"docid": docid, "segment": 0, "kind": "finding", "eventday": day,
                   "resourcekeys": [resource_key(resource)] if RESOURCE_OCID.fullmatch(resource) else [],
                   "content": json.dumps(summary, separators=(",", ":")),
                   "blobid": base64.b64encode(zlib.compress(json.dumps(state, separators=(",", ":")).encode(), 3)).decode()}
            if self._save(self.bucket, row, option="IF_PRESENT" if previous else "IF_ABSENT", etag=etag,
                          ttl=max(1, ttl - elapsed) if ttl else 0, region=region):
                return
        raise RuntimeError("Finding changed concurrently; retry the scan batch")

    def current_finding(self, key):
        row, _ = self._row(self.bucket, self._id(f"current-finding/{key}"))
        return json.loads(row["content"]) if row else None

    def current_finding_history(self, key):
        row, _ = self._row(self.bucket, self._id(f"current-finding/{key}"))
        return json.loads(zlib.decompress(base64.b64decode(row["blobid"]))) if row else None

    def iter_current_findings(self, lower, upper):
        for row in self._query(self.bucket, conditions="kind = 'finding' AND eventday >= $lower AND eventday <= $upper",
                               variables={"lower": lower, "upper": upper},
                               projection="content", index="finding_day", consistency="EVENTUAL"):
            yield json.loads(row["content"])

    def current_findings_page(self, day, page, limit):
        request = QueryDetails(
            statement=(f"DECLARE $day STRING; SELECT /*+ FORCE_INDEX({self.bucket} finding_day) */ "
                       f"content FROM {self.bucket} WHERE kind = 'finding' AND eventday = $day"),
            compartment_id=self.compartment_id, variables={"$day": day}, consistency="EVENTUAL")
        result = self.client.query(request, limit=limit, **({"page": page} if page else {}))
        return [json.loads(row["content"]) for row in result.data.items], result.headers.get("opc-next-page")

    def search_current_findings(self, lower, upper, compartment, terms, page, limit):
        variables = {"$lower": lower, "$upper": upper}
        filters = ["kind = 'finding'", "eventday >= $lower", "eventday <= $upper"]
        if compartment and compartment not in "root":
            variables["$compartment"] = compartment
            filters.append("contains(lower(parse_json(t.content).metadata.compartment_path), $compartment)")
        for index, (term, rule_ids, resource_ids) in enumerate(terms):
            key = f"$term{index}"
            variables[key] = json.dumps(term, ensure_ascii=True)[1:-1].lower()
            alternatives = [f"contains(lower(t.content), {key})"]
            for field, values in (("rule_id", rule_ids), ("resource_id", resource_ids)):
                for offset, value in enumerate(values):
                    bind = f"${field}{index}_{offset}"
                    variables[bind] = value
                    alternatives.append(f"parse_json(t.content).metadata.{field} = {bind}")
            filters.append(f"({' OR '.join(alternatives)})")
        declarations = " ".join(f"{key} STRING;" for key in variables)
        statement = (f"DECLARE {declarations} SELECT /*+ FORCE_INDEX({self.bucket} finding_day) */ content "
                     f"FROM {self.bucket} t WHERE {' AND '.join(filters)}")
        request = QueryDetails(statement=statement, compartment_id=self.compartment_id, variables=variables,
                               consistency="EVENTUAL", max_read_in_k_bs=512)
        result = self.client.query(request, limit=limit, **({"page": page} if page else {}))
        return [json.loads(row["content"]) for row in result.data.items], result.headers.get("opc-next-page")

    def latest_finding_day(self, lower, upper):
        rows = self._query(self.bucket, conditions="kind = 'finding' AND eventday >= $lower AND eventday <= $upper",
                           variables={"lower": lower.isoformat(), "upper": upper.isoformat()},
                           projection="eventday", index="finding_day", consistency="EVENTUAL")
        return max((row["eventday"] for row in rows), default=None)

    def list_page(self, prefix, start, limit):
        names = [name for name in self.list(prefix) if start is None or name >= start]
        return names[:limit], names[limit] if len(names) > limit else None

    def document_page(self, prefix, token, limit):
        table = self._table(prefix)
        request = QueryDetails(
            statement=(f"DECLARE $root STRING; $prefix STRING; SELECT t.name, t.content, t.parts, t.blobid, t.stamp "
                       f"FROM {table} t WHERE t.kind = 'object' AND t.rootkey = $root AND starts_with(t.name, $prefix)"),
            compartment_id=self.compartment_id, consistency="EVENTUAL",
            variables={"$root": self._index(self._scope(prefix, 1)), "$prefix": prefix})
        result = self.client.query(request, limit=limit, **({"page": token} if token else {}))
        return [{**json.loads(self._content(table, row)), "created_at": row["stamp"]}
                for row in result.data.items], result.headers.get("opc-next-page")

    def inventory(self, prefix):
        return [(row["name"], row["versionid"]) for row in self._list(prefix, "name, versionid")]

    def list_versions(self, name, limit=30):
        table = self._table(name)
        row, _ = self._row(table, self._id(name))
        if not row:
            return []
        previous = self._query(table, conditions="kind = $kind AND rootkey = $root",
                               variables={"kind": "version", "root": self._index(name)},
                               projection="versionid, stamp, bytecount")
        rows = sorted([row, *(r for r in previous if r["versionid"] != row["versionid"])],
                      key=lambda r: r["stamp"], reverse=True)
        return [{"version_id": r["versionid"], "modified": r["stamp"], "size": r["bytecount"], "deleted": False}
                for r in rows[:limit]]

    def get_version(self, name, version_id):
        table = self._table(name)
        row, _ = self._row(table, self._id(name))
        if not row or row["versionid"] != version_id:
            row, _ = self._row(table, self._id(f"{name}/version/{version_id}"))
        return self._content(table, row)
