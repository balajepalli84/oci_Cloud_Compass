"""Lossless tenant-scoped evidence copies in private Object Storage."""
import gzip
import hashlib
import json


class EvidenceArchive:
    def __init__(self, store, tenant):
        self.store = store
        self.prefix = f"tenants/{tenant}/"

    def save(self, path, raw):
        if isinstance(raw, str):
            raw = raw.encode()
        name = self.prefix + path + ".gz"
        self.store.put_new(name, gzip.compress(raw, compresslevel=3, mtime=0), "application/gzip")
        return name

    def read(self, path):
        data = self.store.get(self.prefix + path + ".gz")
        return gzip.decompress(data) if data is not None else None

    @staticmethod
    def record_parts(stream, at, record):
        raw = json.dumps(record, sort_keys=True, default=str, separators=(",", ":")).encode()
        digest = hashlib.sha256(raw).hexdigest()
        return f"{stream}/dt={at[:10]}/{digest}.json", raw

    def record(self, stream, at, record):
        return self.save(*self.record_parts(stream, at, record))
