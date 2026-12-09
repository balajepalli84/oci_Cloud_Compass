"""Helpers shared by the NIST checks: timestamps, IAM policy statements, secret patterns, cached lookups."""
from __future__ import annotations

import base64
import binascii
import gzip
import io
import json
import re
from datetime import datetime, timezone

from ...cis_rules.sources import _cached, _compartments, _search  # noqa: F401  (re-exported for the checks)

GONE = {"TERMINATED", "TERMINATING", "DELETED", "DELETING", "UNAVAILABLE"}
ADMIN_GROUP = "administrators"
ADMIN_POLICIES = {"tenant admin policy", "psm-root-policy"}


# ---------------------------------------------------------------- time
def parse_time(value) -> datetime | None:
    """An aware datetime from an ISO string or datetime; None when absent or unreadable."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def days_since(value, now: datetime | None = None) -> int | None:
    when = parse_time(value)
    return None if when is None else int(((now or datetime.now(timezone.utc)) - when).total_seconds() // 86400)


def days_until(value, now: datetime | None = None) -> int | None:
    since = days_since(value, now)
    return None if since is None else -since


# ---------------------------------------------------------------- IAM policy statements
_ALLOW = re.compile(r"^\s*allow\s+(?P<subject>.+?)\s+to\s+(?P<what>\{[^}]*\}|[a-z-]+\s+[a-z0-9_-]+)\s+in\s+"
                    r"(?P<location>.+?)(?:\s+where\s+(?P<where>.+))?\s*$", re.I | re.S)
_TRUST = re.compile(r"^\s*(endorse|admit)\b", re.I)
SUBJECT_KINDS = ("dynamic-group", "group", "any-user", "any-group", "service", "resource")


def parse_statement(statement: str) -> dict | None:
    """{subjects:[(kind, name)], verb, resource, permissions, location, tenancy, where} for an Allow statement."""
    m = _ALLOW.match(statement or "")
    if not m:
        return None
    what = m["what"].strip()
    if what.startswith("{"):
        verb, resource, perms = None, None, [p.strip().upper() for p in what.strip("{}").split(",") if p.strip()]
    else:
        verb, resource = (w.lower() for w in what.split(None, 1))
        perms = []
    location = " ".join(m["location"].split())
    return {"subjects": subjects(m["subject"]), "verb": verb, "resource": resource, "permissions": perms,
            "location": location, "tenancy": location.lower().startswith("tenancy"),
            "where": (m["where"] or "").strip() or None}


def subjects(text: str) -> list[tuple[str, str]]:
    """[(kind, name)]: 'group A, group 'Dom'/'B'' -> [('group','A'), ('group','B')]. Names lose domain and quotes."""
    out, kind = [], None
    for part in text.split(","):
        part = part.strip()
        low = part.lower()
        found = next((k for k in SUBJECT_KINDS if low == k or low.startswith(k + " ")), None)
        if found:
            kind, part = found, part[len(found):].strip()
        if kind is None:
            continue
        name = part.split("/")[-1].strip().strip("'\"")
        if name.lower().startswith("id "):
            name = name[3:].strip()
        out.append((kind, name))
    return out


def is_trust_statement(statement: str) -> bool:
    return bool(_TRUST.match(statement or ""))


def is_admin_group(kind: str, name: str) -> bool:
    return kind == "group" and name.lower() == ADMIN_GROUP


def exempt_policy(policy: dict) -> bool:
    return (policy.get("name") or "").lower() in ADMIN_POLICIES


# ---------------------------------------------------------------- secrets in configuration
SECRET_PATTERNS = {
    "private key": re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
    "password or token assignment": re.compile(
        r"(?i)(?<![a-z])(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|token|client[_-]?secret)\b"
        r"[\"']?\s*[:=]\s*[\"']?(?!\$|<|\{\{)[^\s\"'#]{6,}"),
    "credentials in a URL": re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s:@$]{3,}@"),
    "AWS access key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
}
SECRET_KEY_NAME = re.compile(r"(?i)(pass(word|wd)?|pwd|secret|token|api[_-]?key|private[_-]?key|credential|conn(ection)?[_-]?str)")
IGNORED_METADATA = {"ssh_authorized_keys"}
MAX_TEXT = 256 * 1024


def secret_hits(text: str) -> list[str]:
    """Names of the credential patterns found in `text` (the matched values are never returned)."""
    text = (text or "")[:MAX_TEXT]
    return [name for name, rx in SECRET_PATTERNS.items() if rx.search(text)]


def decode_user_data(value: str) -> str:
    """cloud-init user_data: base64, optionally gzip. Falls back to the raw string."""
    try:
        raw = base64.b64decode(value, validate=False)
    except (binascii.Error, ValueError, TypeError):
        return value or ""
    if raw[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
                raw = stream.read(MAX_TEXT)
        except (OSError, EOFError):
            return ""
    return raw[:MAX_TEXT].decode("utf-8", "ignore")


def metadata_hits(metadata: dict | None, extended: dict | None = None) -> list[dict]:
    """[{key, patterns}] for instance metadata and extended metadata entries that look like they hold credentials."""
    out = []
    for source, items in (("metadata", metadata or {}), ("extended_metadata", extended or {})):
        for key, value in items.items():
            if key in IGNORED_METADATA:
                continue
            text = decode_user_data(value) if key == "user_data" and isinstance(value, str) else (
                value if isinstance(value, str) else json.dumps(value, default=str))
            found = secret_hits(text)
            if found:
                out.append({"key": f"{source}.{key}", "patterns": found})
    return out


def config_hits(config: dict | None) -> list[dict]:
    """[{key, reason}] for Functions configuration entries that hold credentials in plain text."""
    out = []
    for key, value in (config or {}).items():
        value = value if isinstance(value, str) else str(value)
        if value.startswith("ocid1.vaultsecret."):
            continue
        found = secret_hits(value)
        if found:
            out.append({"key": key, "reason": ", ".join(found)})
        elif SECRET_KEY_NAME.search(key) and len(value) >= 8:
            out.append({"key": key, "reason": "credential-like key holds a literal value"})
    return out


def has_tag(item: dict, key: str, values) -> bool:
    """True when a freeform tag or a defined tag in any namespace named `key` has one of `values` (case-insensitive)."""
    wanted = {str(v).lower() for v in values or []}
    key = key.lower()
    tags = [item.get("freeform_tags") or {}, *(item.get("defined_tags") or {}).values()]
    return any(k.lower() == key and str(v).lower() in wanted for t in tags for k, v in t.items())


def path_covers(parent: str | None, child: str | None) -> bool:
    """A compartment path covers itself and its subcompartments ('/' covers everything)."""
    if not parent or not child:
        return False
    parent, child = parent.rstrip("/").lower(), child.rstrip("/").lower()
    return parent == "" or child == parent or child.startswith(parent + "/")
