import json
import os
from functools import lru_cache
from urllib.parse import urlsplit

import jwt


class AuthConfigurationError(RuntimeError):
    pass


class SigningKeysUnavailable(RuntimeError):
    pass


def sso_config(*, required=False):
    raw = os.environ.get("FINOPS_SSO")
    if not raw and not required:
        return {}
    try:
        config = json.loads(raw or "{}")
    except ValueError as error:
        raise AuthConfigurationError("FINOPS_SSO must contain valid JSON") from error
    if not isinstance(config, dict):
        raise AuthConfigurationError("FINOPS_SSO must contain a JSON object")
    if config.get("access", "group") not in ("group", "domain"):
        raise AuthConfigurationError("Invalid FINOPS_SSO access setting")
    if required:
        for key in ("jwks", "issuer", "audience", "scope", "clientId"):
            if not isinstance(config.get(key), str) or not config[key].strip():
                raise AuthConfigurationError(f"Missing FINOPS_SSO setting: {key}")
        https_origin(config["jwks"])
    return config


def https_origin(url):
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        port = parsed.port
    except (ValueError, TypeError, AttributeError) as error:
        raise AuthConfigurationError("Invalid HTTPS URL in FINOPS_SSO") from error
    if (parsed.scheme != "https" or not host or parsed.username is not None
            or any(not (char.isascii() and (char.isalnum() or char in ".-")) for char in host)):
        raise AuthConfigurationError("Invalid HTTPS URL in FINOPS_SSO")
    return f"https://{host}" + (f":{port}" if port else "")


class SigningKeyClient(jwt.PyJWKClient):
    def get_signing_keys(self, refresh=False):
        try:
            return super().get_signing_keys(refresh)
        except (jwt.PyJWTError, ValueError, TypeError, KeyError, OSError) as error:
            raise SigningKeysUnavailable("Could not load usable Oracle signing keys") from error


@lru_cache(maxsize=1)
def signing_keys(uri):
    return SigningKeyClient(uri, timeout=5, lifespan=3600)


def dashboard_access(token, *, gateway_session=False):
    """Return the HTTP status for a token presented to the spend API."""
    config = sso_config(required=True)
    client_id = os.environ.get("FINOPS_NATIVE_CLIENT") if gateway_session else config["clientId"]
    if not client_id:
        raise AuthConfigurationError("Missing FINOPS_NATIVE_CLIENT for gateway sessions")
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str) or not header["kid"]:
            return 401
        key = signing_keys(config["jwks"]).get_signing_key(header["kid"]).key
        claims = jwt.decode(token, key, algorithms=["RS256"], issuer=config["issuer"],
                            audience=config["audience"], leeway=15,
                            options={"require": ["exp", "iss", "aud", "sub"]})
    # An unknown kid is a token failure. Failures loading the key set are server errors.
    except (jwt.InvalidTokenError, jwt.PyJWKClientError, OverflowError):
        return 401
    scopes = claims.get("scope", "")
    if (claims.get("tok_type") != "AT" or claims.get("sub_type") != "user"
            or claims.get("client_id") != client_id
            or not isinstance(scopes, str)
            or not {config["scope"], "/dashboard.read"}.intersection(scopes.split())):
        return 403
    if config.get("access", "group") == "group":
        groups = claims.get("finops_dashboard_groups", [])
        if not isinstance(groups, list) or "AgenticObjectReaders" not in groups:
            return 403
    return 200
