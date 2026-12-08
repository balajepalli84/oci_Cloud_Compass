"""Key, time and facet helpers for the v3 tables. Pure functions, no I/O.

OCI NoSQL limits a primary key and a secondary index key to 64 bytes each, so long values such as
OCIDs are hashed for keys and stored in full in their own columns.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone

SEV_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
REVERSE_EPOCH_MS = 253402300799999          # 9999-12-31T23:59:59.999Z: newest first sorts ascending
FACET_BYTES = 24
TENANT_ID = re.compile(r"t[0-9a-z]{7}")


def digest(value: str, size: int) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:size]


def tenant(tid: str) -> str:
    """Every repository call starts here, so a malformed tenant can never reach a query."""
    if not isinstance(tid, str) or not TENANT_ID.fullmatch(tid):
        raise ValueError("Invalid tenant id.")
    return tid


def rkey(resource_id: str) -> str:
    return digest(resource_id, 16)


def fid(rule_id: str, check: str | None = None) -> str:
    return digest(f"{rule_id}|{check or ''}", 12)


def short(value: str | None) -> str:
    """Compartment, actor and similar references in index keys."""
    return digest(value, 16) if value else ""


def finding_key(rule_id: str, resource_id: str, check: str | None = None) -> str:
    """The key the UI already uses for a finding."""
    return f"{rule_id}|{resource_id}" + (f"|{check}" if check else "")


def split_finding_key(key: str) -> tuple[str, str, str | None]:
    parts = key.split("|", 2)
    if len(parts) < 2 or not all(parts[:2]):
        raise ValueError("Invalid finding key.")
    return parts[0], parts[1], parts[2] if len(parts) == 3 else None


def to_ms(value) -> int:
    if isinstance(value, int):
        return value
    if isinstance(value, datetime):
        moment = value
    else:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return int(moment.timestamp() * 1000)


def from_ms(ms: int | None) -> str | None:
    if ms is None:
        return None
    return datetime.fromtimestamp(ms / 1000, timezone.utc).isoformat(timespec="milliseconds" if ms % 1000 else "seconds")


def reverse(ms: int) -> int:
    return REVERSE_EPOCH_MS - ms


def facet(kind: str, value) -> str | None:
    """A short searchable tag such as 's:objectstorage'. Long values are hashed to fit the index key."""
    if value is None or value == "":
        return None
    tag = f"{kind}:{value}"
    if len(tag.encode()) <= FACET_BYTES:
        return tag
    return f"{kind}:{digest(str(value), FACET_BYTES - len(kind) - 1)}"


def compartment_facets(compartment_ids) -> list[str]:
    """One tag for the compartment and one for each ancestor, so a subtree search is one index lookup."""
    return [facet("c", short(cid)) for cid in compartment_ids if cid]


def facets(*groups) -> list[str]:
    return sorted({tag for group in groups for tag in group if tag})
