"""Authenticate Compass HTTP requests at the Function boundary."""
import os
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
        if claims.get("azp", audience) != audience or not claims["sub"]:
            return 401, {}
    except jwt.PyJWKClientConnectionError:
        return 503, {}
    except jwt.PyJWTError:
        return 401, {}
    except (KeyError, ValueError, requests.RequestException):
        return 503, {}
    groups = claims.get("groups")
    identifiers = {v for v in (os.environ.get("COMPASS_ADMIN_GROUP"),
                                os.environ.get("COMPASS_ADMIN_GROUP_ID")) if v}
    def is_admin_group(group):
        if isinstance(group, str):
            return group in identifiers
        return isinstance(group, dict) and any(isinstance(group.get(k), str) and
                                               group[k] in identifiers for k in ("value", "display"))
    administrator = isinstance(groups, list) and any(is_admin_group(group) for group in groups)
    method = method.upper()
    if method != "GET":
        content = headers.get("fn-http-h-content-type") or headers.get("content-type") or ""
        if not isinstance(content, str) or content.partition(";")[0].strip().lower() != "application/json":
            return 415, {}
        read_queries = {"access-findings", "access-credentials", "privileged-activity",
                        "status-rule", "status-explain", "rule-preview", "audit-event-preview"}
        path = urlsplit(url).path.rstrip("/")
        query = method == "POST" and path in {"/admin/api/admin/" + route for route in read_queries}
        suppression = method == "POST" and path in {
            "/admin/api/admin/suppress", "/admin/api/admin/unsuppress", "/admin/api/admin/bulk-suppress"}
        if not (administrator or query or suppression):
            return 403, {}
    for name in ("x-admin-user", "x-admin-email", "x-compass-role", "x-compass-id-token"):
        headers.pop(name, None)
        headers.pop("fn-http-h-" + name, None)
    headers["x-compass-role"] = "administrator" if administrator else "viewer"
    headers.update({"x-admin-user": claims["sub"], "x-admin-email": claims.get("email", "")})
    return 200, headers
