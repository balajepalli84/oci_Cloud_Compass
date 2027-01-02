import unittest
from types import SimpleNamespace
from unittest.mock import patch

from guard import dependencies as d


class InventoryCacheTest(unittest.TestCase):
    def setUp(self):
        self.nodes = {str(i): SimpleNamespace(path=str(i)) for i in range(8)}
        self.tree = SimpleNamespace(root_id="tenant", by_id=self.nodes, subtree=lambda scope: set(self.nodes))
        d._inventory_pages.clear()
        self.addCleanup(d._inventory_pages.clear)
        self.clock = patch.object(d, "monotonic", return_value=10).start()
        self.source = patch.object(d, "_tree_page", side_effect=self.load).start()
        self.addCleanup(patch.stopall)
        self.warnings = []

    def load(self, ctx, tree, region, scope, offset):
        end = int(offset) + 4
        return 200, dict(done=end, total=8, next=end if end < 8 else None, at=offset,
                         nodes=[{"id": offset}], warnings=self.warnings)

    def read(self, user="a", region="r", scope="0", offset="0", reuse="1"):
        return d._inventory_response(None, self.tree, region, scope, dict(offset=offset, reuse=reuse), user)[1]

    def test_complete_pages_preserve_times(self):
        self.read()
        self.read(offset="4")
        merged = self.read()
        self.assertEqual([n["inventoryAt"] for n in merged["nodes"]], ["0", "4"])
        self.assertIsNone(merged["next"])
        self.assertEqual(self.source.call_count, 2)

    def test_isolation(self):
        self.read()
        for kwargs in (dict(user="b"), dict(region="b"), dict(scope="2"), dict(user=None)):
            self.assertFalse(self.read(**kwargs).get("cached"))
        self.nodes["1"].path = "changed"
        self.assertFalse(self.read().get("cached"))

    def test_expiry_warning_and_refresh(self):
        self.read()
        self.assertTrue(self.read()["cached"])
        self.clock.return_value += 121
        self.assertFalse(self.read().get("cached"))
        self.warnings = ["Partial"]
        self.assertFalse(self.read(reuse="0").get("cached"))
        self.assertFalse(self.read().get("cached"))

    def test_cursor_on_missing_page(self):
        self.read()
        self.assertEqual(self.read()["next"], 4)
        self.assertEqual(self.source.call_count, 1)
