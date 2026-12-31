import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from guard import admin


class InvestigationTests(unittest.TestCase):
    def setUp(self):
        self.store = Mock()
        self.store.get_with_etag.return_value = (None, None)
        self.store.put_new.return_value = True
        self.svc = SimpleNamespace(config_store=self.store, audit_store=None, history_store=None)
        self.data = dict(resource="ocid1.group.oc1..sample", path="group-change", region="test",
                         status="Open", impact="High", notes="Review owner")

    def call(self, method="POST", role="administrator", **fields):
        headers = {"x-compass-role": role, "x-admin-user": "test"}
        result = admin.serve(self.svc, method, "/admin/api/admin/investigations", headers,
                             json.dumps({**self.data, **fields}).encode())
        return result[0], json.loads(result[2])

    def test_admin_only(self):
        for method in ("GET", "POST"):
            self.assertEqual(self.call(method, "viewer")[0], 403)
        self.store.get_with_etag.assert_not_called()

    def test_versioning_and_resolution(self):
        status, reply = self.call()
        self.assertEqual(status, 200)
        row = reply["item"]
        self.store.get_with_etag.return_value = (self.store.put_new.call_args.args[1], "etag")
        self.assertEqual(self.call("GET")[1]["items"], [row])
        self.assertEqual(self.call()[0], 409)
        self.assertEqual(self.call(status="Resolved", expected=row["updated"])[0], 400)
        status, result = self.call(status="Resolved", verification="Confirmed by owner", expected=row["updated"])
        self.assertEqual(status, 200)
        self.assertEqual([v["status"] for v in result["item"]["history"]], ["Open", "Resolved"])
        self.assertEqual(self.store.put_if_match.call_args.args[-1], "etag")

    def test_rejects_invalid_payloads_and_write_race(self):
        for patch in (dict(impact="invalid"), dict(due="bad"), dict(status="Assigned"),
                      dict(notes="x"*1501), dict(unexpected=True)):
            self.assertEqual(self.call(**patch)[0], 400)
        self.store.put_new.return_value = False
        self.assertEqual(self.call()[0], 409)
