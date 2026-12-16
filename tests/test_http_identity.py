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


def test_multiple_audiences_require_explicit_authorized_party(signed):
    def check(**claims):
        token = signed(aud=["compass", "other"], **claims)
        return http_identity.authenticate("GET", "/admin/", {"x-compass-id-token": token})[0]
    assert check() == check(azp="other") == 401
    assert check(azp="compass") == 200


def test_restricted_portal_requires_membership_separate_from_admin(signed, monkeypatch):
    monkeypatch.setenv("COMPASS_PORTAL_GROUP", "reviewers")
    monkeypatch.setenv("COMPASS_PORTAL_GROUP_ID", "review-id")
    monkeypatch.setenv("COMPASS_ADMIN_GROUP", "operators")
    monkeypatch.setattr(http_identity, "_domain_members", lambda *args: {"directory-member"})

    def check(path, **claims):
        return http_identity.authenticate("GET", path, {"x-compass-id-token": signed(**claims)})[0]

    for route in ("/admin/", "/admin/api/data", "/admin/api/admin/whoami"):
        assert check(route, groups=["operators"]) == 403
        assert check(route, groups=[{"value": "review-id"}]) == 200
        assert check(route, user_id="directory-member") == 200
    assert check("/admin/api/admin/rules", groups=["reviewers"]) == 403
    assert check("/admin/api/admin/rules", groups=["reviewers", "operators"]) == 200
    monkeypatch.setattr(http_identity, "_domain_members", lambda *args: 1 / 0)
    assert check("/admin/api/data") == 403


def test_domain_member_write_scope(signed, monkeypatch):
    monkeypatch.setenv("COMPASS_ADMIN_GROUP", "test-administrators")
    h = {"x-compass-id-token":signed(), "content-type":"application/json", "x-compass-role":"administrator"}
    path = "/admin/api/admin/"
    for route in ("rules", "risk-review", "scan"):
        assert http_identity.authenticate("POST", path + route, h)[0] == 403
    for route in ("suppress", "unsuppress", "bulk-suppress", "resolve", "reopen", "bulk-finding-status", "resource-trackers", "finding-ownership"):
        assert http_identity.authenticate("POST", path + route, h)[0] == 200
        assert http_identity.authenticate("PUT", path + route, h)[0] == 403
        assert http_identity.authenticate("POST", path + route, {})[0] == 401
    assert http_identity.authenticate("POST", path + "access-findings", h)[0] == 200
    assert http_identity.authenticate("GET", path + "rules", h)[0] == 403
    assert http_identity.authenticate("POST", path + "privileged-activity", h | {"content-type":["application/json","application/json"]})[0] == 200
    assert http_identity.authenticate("POST", path + "resolve", h | {"content-type":"application/octet-stream", "x-compass-request":"json"})[0] == 200
    h["x-compass-id-token"] = signed(groups=["test-administrators"])
    assert http_identity.authenticate("POST", path + "risk-review", h)[0] == 200
    assert http_identity.authenticate("POST", path + "risk-review", h | {"content-type":"text/plain"})[0] == 415

def test_administrator_verified_by_directory(signed, monkeypatch):
    monkeypatch.setenv("COMPASS_ADMIN_GROUP_ID", "configured-group")
    monkeypatch.setattr(http_identity, "_domain_members", lambda domain, group, minute: {"member-id"} if group == "configured-group" else set())
    headers = {"x-compass-id-token": signed(user_id="member-id"), "content-type": "application/json"}
    assert http_identity.authenticate("GET", "/admin/api/admin/whoami", headers)[1]["x-compass-role"] == "administrator"
    assert http_identity.authenticate("POST", "/admin/api/admin/risk-review", headers)[0] == 200
    headers["x-compass-id-token"] = signed(user_id="other-id")
    assert http_identity.authenticate("POST", "/admin/api/admin/risk-review", headers)[0] == 403


def test_backend_errors_do_not_disclose_service_messages(monkeypatch):
    from guard import admin, viewer

    def failed(*args, **kwargs):
        exc = RuntimeError("private endpoint and request body")
        exc.message = "private backend message"
        exc.request_id = "test-request-123"
        raise exc

    monkeypatch.setattr(admin, "_serve", failed)
    monkeypatch.setattr(viewer, "data_response", failed)
    status, _, body = admin.serve(None, "GET", "/admin/api/admin/rules")
    assert status == 424 and "private" not in body and "test-request-123" in body
    status, _, body = viewer.serve(None, "GET", "/admin/api/data")
    assert status == 500 and "private" not in body


def test_member_bulk_suppression_persists_comment_date_and_history():
    import json
    from guard import admin
    from guard.store import MemoryStore
    svc = SimpleNamespace(config_store=MemoryStore(), audit_store=MemoryStore(), config_object="rules.json")
    headers = {"x-admin-user":"member", "origin":"https://compass.example", "content-type":"application/json"}
    date = (datetime.now(timezone.utc) + timedelta(days=7)).date().isoformat()
    body = {"filters":[{"label":"Rule","value":"rule"}],"rows":[{"key":"rule|one","rule_id":"rule","resource_id":"one"},{"key":"rule|two","rule_id":"rule","resource_id":"two"}], "action":"suppress", "reason":"Maintenance window", "expires_on":date}
    def post(data):
        return admin.serve(svc,"POST","/admin/api/admin/bulk-suppress",headers,json.dumps(data).encode())[0]
    assert post(body | {"action":"resolve"}) == 400
    assert post(body | {"expires_on":"2020-01-01"}) == 400
    assert post(body | {"filters":[]}) == 400
    assert post(body | {"filters":[{"label":"Rule","value":"TAG-002"}]}) == 400
    assert post(body | {"filters":[{"label":"Category","value":"CIS"}]}) == 400
    assert not admin.read_suppressions(svc)[0]
    assert post(body) == post(body) == 200
    items = admin.read_suppressions(svc)[0]
    for key in ("rule|one","rule|two"):
        row = items[key]
        assert (row["by"],row["reason"],row["expires_on"]) == ("member","Maintenance window",date)
        assert len(row["history"]) == 1 and row["history"][0]["expires_on"] == date
