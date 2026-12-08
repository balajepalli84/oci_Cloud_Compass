"""Object Storage access, a notifier and a dispatcher, each with an in-memory/local twin for tests."""
from __future__ import annotations

import json
import os
import logging
from concurrent.futures import ThreadPoolExecutor

import oci

log = logging.getLogger("guard.store")


class ObjectStore:
    def __init__(self, ctx, namespace: str, bucket: str):
        self.ctx, self.namespace, self.bucket = ctx, namespace, bucket

    @property
    def _c(self):
        return self.ctx.client(oci.object_storage.ObjectStorageClient)

    def get(self, name: str) -> bytes | None:
        try:
            return self._c.get_object(self.namespace, self.bucket, name).data.content
        except oci.exceptions.ServiceError as e:
            if e.status == 404:
                return None
            raise

    def put(self, name: str, body: bytes | str, content_type: str = "application/json") -> None:
        if isinstance(body, str):
            body = body.encode()
        self._c.put_object(self.namespace, self.bucket, name, body, content_type=content_type)

    def put_new(self, name: str, body: bytes | str, content_type: str = "application/json") -> bool:
        """Write only if the object does not exist (never overwrites; required for WORM buckets).
        Returns False when it already exists, which makes retried writes idempotent."""
        if isinstance(body, str):
            body = body.encode()
        try:
            self._c.head_object(self.namespace, self.bucket, name)   # needs only inspect, not overwrite
            return False
        except oci.exceptions.ServiceError as e:
            if e.status != 404:
                raise
        try:
            self._c.put_object(self.namespace, self.bucket, name, body, content_type=content_type,
                               if_none_match="*")
        except oci.exceptions.ServiceError as e:
            if e.status in (409, 412):
                return False
            raise
        return True

    def uri(self, name: str) -> str:
        return f"oci://{self.bucket}@{self.namespace}/{name}"

    # --- optimistic concurrency and versions (used by the admin function on the versioned config bucket)
    def get_with_etag(self, name: str):
        try:
            r = self._c.get_object(self.namespace, self.bucket, name)
        except oci.exceptions.ServiceError as e:
            if e.status == 404:
                return None, None
            raise
        return r.data.content, r.headers.get("etag")

    def put_if_match(self, name: str, body: bytes | str, etag: str) -> bool:
        """Overwrite only if the object still has `etag` (someone else saving first makes this False)."""
        if isinstance(body, str):
            body = body.encode()
        try:
            self._c.put_object(self.namespace, self.bucket, name, body, content_type="application/json", if_match=etag)
        except oci.exceptions.ServiceError as e:
            if e.status in (409, 412):
                return False
            raise
        return True

    def list_versions(self, name: str, limit: int = 30) -> list[dict]:
        r = self._c.list_object_versions(self.namespace, self.bucket, prefix=name, limit=200)
        out = [{"version_id": v.version_id, "modified": v.time_modified.isoformat() if v.time_modified else None,
                "size": v.size, "deleted": bool(getattr(v, "is_delete_marker", False))}
               for v in (r.data.items or []) if v.name == name]
        out.sort(key=lambda v: v["modified"] or "", reverse=True)
        return out[:limit]

    def get_version(self, name: str, version_id: str) -> bytes | None:
        try:
            return self._c.get_object(self.namespace, self.bucket, name, version_id=version_id).data.content
        except oci.exceptions.ServiceError as e:
            if e.status == 404:
                return None
            raise

    def document_page(self, prefix, start, limit):
        if start and not start.startswith(prefix):
            raise ValueError("Invalid object continuation")
        page = self._c.list_objects(self.namespace, self.bucket, prefix=prefix, start=start,
                                    fields="name,timeCreated", limit=limit).data
        def read(obj):
            row = self.get_json(obj.name)
            if row is not None:
                return {**row, "created_at": obj.time_created.isoformat() if obj.time_created else None}
        with ThreadPoolExecutor(max_workers=6) as pool:
            return [row for row in pool.map(read, page.objects) if row is not None], page.next_start_with

    def list(self, prefix: str) -> list[str]:
        """Object names under a prefix (pages through the whole listing)."""
        names: list[str] = []
        start = None
        while True:
            r = self._c.list_objects(self.namespace, self.bucket, prefix=prefix, start=start,
                                     fields="name", limit=1000).data
            names += [o.name for o in r.objects]
            start = r.next_start_with
            if not start:
                return names

    def get_json(self, name: str):
        raw = self.get(name)
        return None if raw is None else json.loads(raw)

    def list_groups(self, prefix: str) -> list[str]:
        """List the next level of object prefixes without reading individual objects."""
        groups, start = [], None
        while True:
            page = self._c.list_objects(self.namespace, self.bucket, prefix=prefix, delimiter="/",
                                        start=start, limit=1000).data
            groups.extend(page.prefixes or [])
            start = page.next_start_with
            if not start:
                return groups

    def list_page(self, prefix: str, start: str | None, limit: int) -> tuple[list[str], str | None]:
        page = self._c.list_objects(self.namespace, self.bucket, prefix=prefix, start=start,
                                    fields="name", limit=limit).data
        return [obj.name for obj in page.objects], page.next_start_with

    def inventory(self, prefix: str) -> list[tuple[str, str]]:
        """Object names and ETags, without reading the bodies."""
        entries, start = [], None
        while True:
            page = self._c.list_objects(self.namespace, self.bucket, prefix=prefix, start=start,
                                        fields="name,etag", limit=1000).data
            entries.extend((obj.name, obj.etag) for obj in page.objects)
            start = page.next_start_with
            if not start:
                return entries

    def put_json(self, name: str, obj) -> None:
        self.put(name, json.dumps(obj, default=str, separators=(",", ":")))


class MemoryStore:
    """Drop-in for tests and local dry runs."""

    def __init__(self, bucket: str = "memory"):
        self.bucket, self.data, self.versions = bucket, {}, {}

    def get(self, name):
        return self.data.get(name)

    def put(self, name, body, content_type="application/json"):
        raw = body.encode() if isinstance(body, str) else body
        self.data[name] = raw
        self.versions.setdefault(name, []).append((f"v{len(self.versions.get(name, [])) + 1}", raw))

    # etag = number of writes so far, enough to model optimistic concurrency in tests
    def get_with_etag(self, name):
        raw = self.data.get(name)
        return (None, None) if raw is None else (raw, str(len(self.versions.get(name, []))))

    def put_if_match(self, name, body, etag):
        if str(len(self.versions.get(name, []))) != etag:
            return False
        self.put(name, body)
        return True

    def list_versions(self, name, limit=30):
        vs = self.versions.get(name, [])
        return [{"version_id": v, "modified": f"2026-01-01T00:00:{i:02d}+00:00", "size": len(b), "deleted": False}
                for i, (v, b) in reversed(list(enumerate(vs)))][:limit]

    def get_version(self, name, version_id):
        return next((b for v, b in self.versions.get(name, []) if v == version_id), None)

    def put_new(self, name, body, content_type="application/json"):
        if name in self.data:
            return False
        self.put(name, body, content_type)
        return True

    def uri(self, name):
        return f"memory://{self.bucket}/{name}"

    def document_page(self, prefix, start, limit):
        names, following = self.list_page(prefix, start, limit)
        return [self.get_json(name) for name in names], following

    def list(self, prefix):
        return sorted(k for k in self.data if k.startswith(prefix))

    def inventory(self, prefix):
        return [(name, self.get_with_etag(name)[1]) for name in self.list(prefix)]

    def list_groups(self, prefix: str) -> list[str]:
        return sorted({prefix + key[len(prefix):].split("/", 1)[0] + "/"
                       for key in self.list(prefix) if "/" in key[len(prefix):]})

    def list_page(self, prefix: str, start: str | None, limit: int) -> tuple[list[str], str | None]:
        names = [name for name in self.list(prefix) if not start or name >= start]
        return names[:limit], names[limit] if len(names) > limit else None

    def get_json(self, name):
        raw = self.get(name)
        return None if raw is None else json.loads(raw)

    def put_json(self, name, obj):
        self.put(name, json.dumps(obj, default=str, separators=(",", ":")))


class TopicNotifier:
    """Publishes to OCI Notifications topics (topics live in the function's own region)."""

    def __init__(self, ctx, region: str | None = None):
        self.ctx, self.region = ctx, region

    def publish(self, topic_id: str, title: str, body: str) -> None:
        client = self.ctx.client(oci.ons.NotificationDataPlaneClient, self.region)
        client.publish_message(
            topic_id, oci.ons.models.MessageDetails(title=title[:100], body=body[:60000]))


class PrintNotifier:
    def __init__(self):
        self.sent: list[tuple[str, str, str]] = []

    def publish(self, topic_id, title, body):
        self.sent.append((topic_id, title, body))
        print(f"\n=== NOTIFICATION -> {topic_id}\n{title}\n{body}\n")


class FunctionDispatcher:
    """Fire-and-forget (detached) invocation of the worker function."""

    def __init__(self, ctx, function_id: str, invoke_endpoint: str, region: str | None = None):
        self.client = ctx.client(
            oci.functions.FunctionsInvokeClient, region,
            service_endpoint=invoke_endpoint, retry_strategy=oci.retry.NoneRetryStrategy(),
            # The SDK's circuit breaker opens after 10 failures and then rejects every remaining call without trying,
            # which turned one burst of 429s into "scan could not be started" for every other region. Back-off is done below.
            circuit_breaker_strategy=oci.circuit_breaker.NoCircuitBreakerStrategy())
        self.function_id = function_id

    def _one(self, payload: dict) -> None:
        self.client.invoke_function(
            self.function_id, invoke_function_body=json.dumps(payload),
            fn_invoke_type="detached")

    @staticmethod
    def _throttled(e) -> bool:
        return getattr(e, "status", None) in (-1, 408, 409, 429, 500, 502, 503, 504)

    def dispatch(self, payloads: list[dict], budget_s: float = 230.0, pace_s: float | None = None) -> list[dict]:
        """Invoke workers with bounded concurrency. 429 'tenancy capacity exceeded' means the tenancy's function
        capacity is saturated: every thread then waits together (a shared cool-down that grows with each 429 and
        shrinks after a success) instead of hammering the service. Gives up on a payload only after repeated
        throttling or when the time budget (the orchestrator's own timeout) is nearly used."""
        import random
        import threading
        import time
        if pace_s is None:
            pace_s = float(os.environ.get("DISPATCH_PACE_MS", "500")) / 1000.0
        failures: list[dict] = []
        lock = threading.Lock()
        state = {"cool_until": 0.0, "delay": 2.0, "next_slot": 0.0}
        t_end = time.monotonic() + budget_s

        def expired(p):
            failures.append({"payload": p, "error": "not started: the orchestrator's time budget was used up"})

        def run(p):
            for attempt in range(12):
                while True:
                    with lock:
                        now = time.monotonic()
                        if now >= t_end or state["cool_until"] >= t_end:
                            return expired(p)
                        wait = state["cool_until"] - now
                    if wait <= 0:
                        break
                    time.sleep(min(wait, 5.0))
                with lock:                     # one start every pace_s across all threads, so a big plan ramps up gently
                    now = time.monotonic()
                    slot = max(now, state["next_slot"])
                    if slot >= t_end:
                        return expired(p)
                    state["next_slot"] = slot + pace_s
                if slot > now:
                    time.sleep(slot - now)
                if time.monotonic() >= t_end:
                    return expired(p)
                try:
                    self._one(p)
                    with lock:
                        state["delay"] = max(2.0, state["delay"] / 2)
                    return
                except Exception as e:  # noqa: BLE001
                    if attempt == 11 or not self._throttled(e) or time.monotonic() > t_end:
                        failures.append({"payload": p, "error": str(e)[:400]})
                        return
                    with lock:
                        state["delay"] = min(state["delay"] * 1.6, 30.0)
                        state["cool_until"] = max(state["cool_until"], time.monotonic() + state["delay"] + random.uniform(0, 2))

        with ThreadPoolExecutor(max_workers=4) as ex:
            list(ex.map(run, payloads))
        return failures


class InlineDispatcher:
    """Runs workers in-process (local dry run and tests)."""

    def __init__(self, run_worker, services):
        self.run_worker, self.services = run_worker, services
        self.results: list[dict] = []

    def dispatch(self, payloads, budget_s=None):
        for p in payloads:
            self.results.append(self.run_worker(self.services, p))
        return []
