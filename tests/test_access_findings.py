import json
from types import SimpleNamespace
from unittest.mock import Mock

# The NoSQL driver disables service imports if it initializes the OCI SDK first.
import oci  # noqa: F401
import pytest
from borneo.exception import InvalidAuthorizationException

from guard import admin
from guard.db.client import Db


def test_related_findings_retries_with_a_fresh_signer(monkeypatch):
    original, fresh = Mock(), Mock()
    db = Db(original, "test", fresh_handle=lambda: fresh)
    denied = InvalidAuthorizationException("NotAuthenticated. The request signature is invalid")
    reads = Mock(side_effect=[denied, [{"result": "recovered"}]])

    def query(self, sql, binds):
        return reads(self.handle, sql, binds)

    monkeypatch.setattr(Db, "query", query)
    binds = {"rid": "resource", "after": ""}
    assert db.query_with_auth_retry("read", binds) == [{"result": "recovered"}]
    assert [call.args for call in reads.call_args_list] == [
        (original, "read", binds), (fresh, "read", binds)
    ]
    fresh.close.assert_called_once_with()
    original.close.assert_not_called()


def test_related_findings_signature_retry_is_bounded_and_reported(monkeypatch):
    original, fresh = Mock(), Mock()
    signer_factory = Mock(return_value=fresh)
    db = Db(original, "test", fresh_handle=signer_factory)
    denied = InvalidAuthorizationException("NotAuthenticated. The request signature is invalid")
    reads = Mock(side_effect=denied)
    monkeypatch.setattr(Db, "query", reads)
    store = SimpleNamespace(resource_findings=lambda rid, after: db.query_with_auth_retry("read", {"rid": rid}))

    status, _, body = admin.serve(SimpleNamespace(store=store), "POST", "/api/admin/access-findings",
                                  body=b'{"id":"resource"}')
    assert status == 424
    assert json.loads(body) == {"error": "Compass could not authenticate to the findings database. Try again."}
    assert reads.call_count == 2
    signer_factory.assert_called_once_with()
    fresh.close.assert_called_once_with()


def test_related_findings_does_not_retry_a_permission_denial(monkeypatch):
    fresh = Mock()
    db = Db(Mock(), "test", fresh_handle=fresh)
    monkeypatch.setattr(Db, "query", Mock(side_effect=InvalidAuthorizationException("NotAuthorized")))

    with pytest.raises(InvalidAuthorizationException, match="NotAuthorized"):
        db.query_with_auth_retry("read", {})
    fresh.assert_not_called()
