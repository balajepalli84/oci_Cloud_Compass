"""Read the caller identity supplied by the gateway."""
from __future__ import annotations

import re


def identity(headers: dict | None) -> str:
    """The signed-in user, as put in X-Admin-User by the gateway's header transformation."""
    h = {str(k).lower(): v for k, v in (headers or {}).items()}
    v = h.get("x-admin-user") or h.get("fn-http-h-x-admin-user") or ""
    if isinstance(v, list):
        v = v[0] if v else ""
    v = str(v).strip()
    return v if v and "${" not in v else "unknown (the gateway did not pass the user)"


def identity_email(headers: dict | None) -> str:
    h = {str(k).lower(): v for k, v in (headers or {}).items()}
    value = h.get("x-admin-email") or h.get("fn-http-h-x-admin-email") or identity(headers)
    if isinstance(value, list):
        value = value[0] if value else ""
    value = str(value).strip()
    return value if re.fullmatch(r"[^\s@<>]+@[^\s@<>]+", value) and "${" not in value else ""
