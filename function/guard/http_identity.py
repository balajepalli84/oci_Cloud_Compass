"""Authenticate Compass HTTP requests at the Function boundary."""
import os
import time
import logging
from functools import lru_cache
from urllib.parse import urlsplit

import jwt
import requests


@lru_cache(maxsize=4)
def _provider(domain):
    if not domain.startswith("https://"):
        raise ValueError("Missing trusted identity domain")
    response = requests.get(domain.rstrip("/") + "/.well-known/openid-configuration",
                            timeout=5, allow_redirects=False)
    response.raise_for_status()
    metadata = response.json()
    uri = metadata["jwks_uri"]
    if urlsplit(uri).scheme != "https" or urlsplit(uri).hostname != urlsplit(domain).hostname:
        raise ValueError("Unexpected signing key endpoint")
    return metadata["issuer"], jwt.PyJWKClient(uri, timeout=5)


MEMBER_POST = {
    "advisory-findings",
    "portal-alerts",
    "suppress", "unsuppress", "resolve", "reopen", "clear", "bulk-suppress", "bulk-finding-status",
    "resource-trackers", "finding-ownership", "change-suppressions",
    "access-findings", "access-credentials", "privileged-activity",
}
MEMBER_GET = {
    "advisory-findings", "whoami", "access-overview", "access-context", "access-identities", "access-events", "access-reviews",
    "privileged-profiles", "privileged-alerts", "risk-prices", "risk-compute", "resource-trackers",
    "change-suppressions", "activity-ignores", "suppressions", "cost-spike", "portal-alerts",
    "finops-dashboard", "audit-detections", "registry-activity", "service-cost-anomalies", "credential-privilege",
}


@lru_cache(maxsize=2)
def _domain_members(domain, group_id, minute):
    import oci
    signer = oci.auth.signers.get_resource_principals_signer()
    client = oci.identity_domains.IdentityDomainsClient({}, signer=signer, service_endpoint=domain,
                                                        timeout=(2, 5))
    group = client.get_group(group_id, attributes="members").data
    return {value for m in group.members or [] if str(m.type).lower() == "user"
            for value in (m.value, getattr(m, "ocid", None)) if value}


def _in_group(claims, prefix, directory_check):
    group_id = os.environ.get(prefix + "_ID")
    identifiers = {v for v in (os.environ.get(prefix), group_id, os.environ.get(prefix + "_OCID")) if v}
    groups = claims.get("groups") or []
    for group in groups if isinstance(groups, list) else [groups]:
        values = (group.get(k) for k in ("value", "display", "id", "name", "ocid")) if isinstance(group, dict) else (group,)
        if any(isinstance(value, str) and value in identifiers for value in values):
            return True
    if directory_check and group_id:
        try:
            members = _domain_members(os.environ["COMPASS_OIDC_DOMAIN"], group_id, int(time.monotonic() // 60))
            return any(claims.get(k) in members for k in ("sub", "user_id", "user_ocid"))
        except Exception:
            logging.getLogger(__name__).warning("Could not verify group membership")
    return False


def authenticate(method, url, headers):
    headers = {str(k).lower(): v for k, v in headers.items()}
    token = headers.get("fn-http-h-x-compass-id-token") or headers.get("x-compass-id-token")
    if not isinstance(token, str) or not token or len(token) > 32768:
        return 401, {}
    audience = os.environ.get("COMPASS_OIDC_AUDIENCE")
    if not audience:
        return 503, {}
    try:
        issuer, keys = _provider(os.environ["COMPASS_OIDC_DOMAIN"])
        key = keys.get_signing_key_from_jwt(token).key
        claims = jwt.decode(token, key, algorithms=["RS256"], audience=audience, issuer=issuer,
                            options={"require": ["exp", "iat", "iss", "aud", "sub"]})
        if isinstance(claims["aud"], list) and len(claims["aud"]) > 1 and "azp" not in claims:
            return 401, {}
        if claims.get("azp", audience) != audience or not isinstance(claims["sub"], str) or not claims["sub"].strip():
            return 401, {}
    except jwt.PyJWKClientConnectionError:
        return 503, {}
    except jwt.PyJWTError:
        return 401, {}
    except (KeyError, ValueError, requests.RequestException):
        return 503, {}
    method = method.upper()
    path = urlsplit(url).path.rstrip("/")
    route = next((path[len(prefix):] for prefix in ("/admin/api/admin/", "/api/admin/") if path.startswith(prefix)), None)
    member = (method == "GET" and ((route is None and "/api/admin/" not in path) or route in MEMBER_GET)
              or method == "POST" and route in MEMBER_POST
              or method == "PUT" and route == "activity-ignores")
    if os.getenv("COMPASS_PORTAL_GROUP") or os.getenv("COMPASS_PORTAL_GROUP_ID"):
        if not _in_group(claims, "COMPASS_PORTAL_GROUP", True):
            return 403, {}
    administrator = _in_group(claims, "COMPASS_ADMIN_GROUP", route == "whoami" or not member)
    if method != "GET":
        content = headers.get("fn-http-h-content-type") or headers.get("content-type") or ""
        values = content if isinstance(content, (list, tuple)) else [content]
        marker = headers.get("fn-http-h-x-compass-request") or headers.get("x-compass-request")
        # A custom browser header requires a CORS preflight. Only use it when the
        # gateway omitted the HTTP media type or supplied the binary transport default.
        if marker == "json" and all(isinstance(v, str) and v.split(";", 1)[0].strip().lower() in ("", "application/octet-stream", "application/json") for v in values):
            values = ["application/json"]
        if not values or not all(isinstance(value, str) and value.partition(";")[0].strip().lower() == "application/json" for value in values):
            return 415, {}
        headers.pop("fn-http-h-content-type", None)
        headers["content-type"] = "application/json"
    if not (member or administrator):
        return 403, {}
    for name in ("x-admin-user", "x-admin-email", "x-compass-role", "x-compass-id-token"):
        headers.pop(name, None)
        headers.pop("fn-http-h-" + name, None)
    headers["x-compass-role"] = "administrator" if administrator else "viewer"
    headers.update({"x-admin-user": claims["sub"], "x-admin-email": claims.get("email", "")})
    return 200, headers
