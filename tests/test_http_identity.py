from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from guard import http_identity


@pytest.fixture
def signed(monkeypatch):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    issuer = "https://identity.example/"
    monkeypatch.setenv("COMPASS_OIDC_DOMAIN", issuer)
    monkeypatch.setenv("COMPASS_OIDC_AUDIENCE", "compass")
    keys = SimpleNamespace(get_signing_key_from_jwt=lambda _: SimpleNamespace(key=key.public_key()))
    monkeypatch.setattr(http_identity, "_provider", lambda _: (issuer, keys))
    now = datetime.now(timezone.utc)
    def issue(**changes):
        claims = dict(iss=issuer, aud="compass", sub="member", iat=now, exp=now+timedelta(minutes=5))
        return jwt.encode(claims | changes, key, algorithm="RS256")
    return issue


def test_signed_identity_replaces_caller_headers(signed):
    status, cleaned = http_identity.authenticate("GET", "/admin/", {
        "fn-http-h-x-compass-id-token":signed(), "fn-http-h-x-admin-user":"other"})
    assert status == 200 and cleaned["x-admin-user"] == "member"
    assert "fn-http-h-x-admin-user" not in cleaned


def test_missing_expired_wrong_audience_and_issuer(signed):
    for token in ("", signed(exp=1), signed(aud="other"), signed(iss="another")):
        assert http_identity.authenticate("GET", "/admin/", {"x-compass-id-token":token})[0] == 401


def test_domain_member_write_scope(signed, monkeypatch):
    monkeypatch.setenv("COMPASS_ADMIN_GROUP", "test-administrators")
    h = {"x-compass-id-token":signed(), "content-type":"application/json", "x-compass-role":"administrator"}
    path = "/admin/api/admin/"
    for route in ("rules", "risk-review", "scan"):
        assert http_identity.authenticate("POST", path + route, h)[0] == 403
    assert http_identity.authenticate("POST", path + "access-findings", h)[0] == 200
    assert http_identity.authenticate("GET", path + "rules", h)[1]["x-compass-role"] == "viewer"
    h["x-compass-id-token"] = signed(groups=["test-administrators"])
    assert http_identity.authenticate("POST", path + "risk-review", h)[0] == 200
    assert http_identity.authenticate("POST", path + "risk-review", h | {"content-type":"text/plain"})[0] == 415
