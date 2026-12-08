"""Daily gzip JSONL copies of the fields used by audit reports."""
import gzip
import hashlib
import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timezone

MAX_ROWS = 3000
MAX_BYTES = 1_100_000
VERSION = 1
FIELDS = ("key", "rule_id", "rule_name", "resource_id", "resource_name", "resource_type",
          "severity", "region", "compartment_path", "first_seen", "resolved_at", "run_id")


def rows(raw):
    for line in (raw or b"").splitlines():
        if line.strip():
            item = json.loads(line)
            if isinstance(item, dict):
                compact = {key: item.get(key) for key in FIELDS}
                evidence = item.get("resolution_evidence") or {}
                if evidence.get("result") in ("resource_not_collected", "outside_rule_scope"):
                    compact["resolved_at"] = None
                yield compact


def raw_prefix(day):
    return f"findings/dt={day}/"


def _prefix(day):
    return f"report-findings/v{VERSION}/dt={day}/"


def manifest_name(day):
    return _prefix(day) + "manifest.json"


def _inventory(store, day):
    entries = sorted((name, (etag or "").strip('"'))
                     for name, etag in store.inventory(raw_prefix(day)) if name.endswith(".jsonl"))
    if any(not etag for _, etag in entries):
        raise ValueError("Findings inventory contains an object without an ETag")
    return entries


def _fingerprint(entries):
    return hashlib.sha256(json.dumps(entries, separators=(",", ":")).encode()).hexdigest()


def _part_name(day, fingerprint, index, checksum):
    return _prefix(day) + f"{fingerprint}/{index:06d}-{checksum}.jsonl.gz"


def manifest(store, day):
    return store.get_json(manifest_name(day))


def current_manifest(store, day):
    index = manifest(store, day)
    if index and index["fingerprint"] == _fingerprint(_inventory(store, day)):
        return index
    return None


def read_part(store, day, index, part):
    checksum = index["parts"][part]
    raw = store.get(_part_name(day, index["fingerprint"], part, checksum))
    if raw is None or hashlib.sha256(raw).hexdigest() != checksum:
        raise ValueError("Missing or invalid report archive part")
    return list(rows(gzip.decompress(raw)))


def compact_day(store, day, deadline=None):
    """Publish a complete, versioned copy only after verifying the source inventory."""
    if date.fromisoformat(day) >= datetime.now(timezone.utc).date():
        raise ValueError("Only closed UTC days can be compacted")
    entries = _inventory(store, day)
    if not entries:
        return {"state": "empty", "source_files": 0}
    fingerprint = _fingerprint(entries)
    previous = manifest(store, day)
    if previous and previous["fingerprint"] == fingerprint:
        return {**previous, "state": "current"}
    parts, pending, size, row_count, written = [], [], 0, 0, 0

    def check_deadline():
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("Daily report archive exceeded its time budget")

    def read(entry):
        name, expected = entry
        raw, etag = store.get_with_etag(name)
        if raw is None or (etag or "").strip('"') != expected:
            raise ValueError("Findings source changed during compaction")
        return list(rows(raw))

    def flush():
        nonlocal pending, size, written
        check_deadline()
        data = gzip.compress(b"".join(pending), compresslevel=6, mtime=0)
        checksum = hashlib.sha256(data).hexdigest()
        store.put_new(_part_name(day, fingerprint, len(parts), checksum), data, "application/gzip")
        parts.append(checksum)
        written += len(data)
        pending, size = [], 0

    with ThreadPoolExecutor(max_workers=16) as pool:
        for start in range(0, len(entries), 32):
            check_deadline()
            for source in pool.map(read, entries[start:start + 32]):
                for row in source:
                    line = json.dumps(row, separators=(",", ":")).encode() + b"\n"
                    if len(line) > MAX_BYTES:
                        raise ValueError("Finding is too large for the archive page")
                    if pending and (len(pending) >= MAX_ROWS or size + len(line) > MAX_BYTES):
                        flush()
                    pending.append(line)
                    size += len(line)
                    row_count += 1
    if pending or not parts:
        flush()
    if entries != _inventory(store, day):
        raise ValueError("Findings source changed before publishing the archive")
    index = {"fingerprint": fingerprint, "parts": parts, "source_files": len(entries),
             "rows": row_count, "gzip_bytes": written}
    store.put_json(manifest_name(day), index)
    return {**index, "state": "built"}
