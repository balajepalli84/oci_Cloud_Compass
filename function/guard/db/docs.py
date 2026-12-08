"""Tenant documents (rules, Activity policy, suppressions, ...) with optimistic locking and revisions.

Row rev=0 holds the current body. Saving replaces it only if it is unchanged since it was read (its
version, passed around as an opaque etag) and stores the previous body as rev=<its save time>, in the
same atomic batch.
"""
from __future__ import annotations

import base64
import json
import time

from . import keys
from .client import Put

MAX_BODY = 400_000


class Docs:
    def __init__(self, db):
        self.db = db
        self.table = db.table("tenant.doc")

    def _key(self, tid, name, rev=0):
        if not name or len(name) > 64:
            raise ValueError("Invalid document name.")
        return {"tid": keys.tenant(tid), "name": name, "rev": rev}

    def get(self, tid: str, name: str) -> tuple[dict | list | None, str | None]:
        row, version = self.db.get(self.table, self._key(tid, name))
        return (row["body"], _etag(version)) if row else (None, None)

    def save(self, tid: str, name: str, body, *, etag: str | None, by: str | None = None) -> bool:
        """etag None creates the document only if it does not exist. False when someone saved first."""
        if len(json.dumps(body, default=str)) > MAX_BODY:
            raise ValueError("Document is too large.")
        key = self._key(tid, name)
        row = {**key, "saved": int(time.time() * 1000), "saved_by": by, "body": body, "body_ref": None}
        if etag is None:
            return self.db.write([Put(self.table, row, if_absent=True)])
        previous, version = self.db.get(self.table, key)
        if previous is None or _etag(version) != etag:
            return False
        archived = {**previous, "rev": previous["saved"]}
        return self.db.write([Put(self.table, row, match_version=version),
                              Put(self.table, archived, if_absent=True, required=False)])

    def revisions(self, tid: str, name: str, limit: int = 30) -> list[dict]:
        """Current first, then older revisions newest first (bodies omitted)."""
        current, _ = self.db.get(self.table, self._key(tid, name))
        if current is None:
            return []
        older = self.db.query(
            f"SELECT t.rev, t.saved, t.saved_by FROM {self.table} t WHERE t.tid = $tid AND t.name = $name "
            f"AND t.rev > 0 ORDER BY t.tid DESC, t.name DESC, t.rev DESC LIMIT {max(1, min(int(limit), 100)) - 1}",
            {"tid": keys.tenant(tid), "name": name})
        return [{k: current[k] for k in ("rev", "saved", "saved_by")}, *older]

    def revision(self, tid: str, name: str, rev: int):
        row, _ = self.db.get(self.table, self._key(tid, name, int(rev)))
        return row["body"] if row else None


def _etag(version) -> str | None:
    return base64.urlsafe_b64encode(version.get_bytes()).decode() if version is not None else None
