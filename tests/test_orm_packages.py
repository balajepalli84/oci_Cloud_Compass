import json
import sys
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from build_orm_stack import build


class ResourceManagerPackages(unittest.TestCase):
    def test_addon_contains_one_target_and_no_core_resources(self):
        with tempfile.TemporaryDirectory() as tmp:
            package = Path(tmp) / "relay.zip"
            revision = "b" * 40
            build(revision, package, regional_addon=True)
            with ZipFile(package) as archive:
                self.assertEqual(set(archive.namelist()), {
                    "main.tf", "schema.yaml", ".terraform.lock.hcl", "compass_package.tf",
                    "modules/audit_foundation/main.tf", "modules/audit_relay/main.tf",
                    "modules/audit_connector/main.tf",
                })
                root = archive.read("main.tf").decode()
                self.assertEqual(root.count('provider "oci" {'), 2)
                self.assertEqual(root.count("{ oci = oci.target }"), 3)
                self.assertIn(revision.encode(), archive.read("compass_package.tf"))

    def test_home_package_omits_remote_providers_and_preserves_application(self):
        with tempfile.TemporaryDirectory() as tmp:
            standard, home = (Path(tmp) / name for name in ("standard.zip", "home.zip"))
            revision = "a" * 40
            build(revision, standard)
            build(revision, home, home_region_only=True)
            with ZipFile(standard) as full, ZipFile(home) as scoped:
                self.assertEqual(set(scoped.namelist()) - set(full.namelist()), {"regional_deploy_url.tf"})
                self.assertIn(revision.encode(), scoped.read("regional_deploy_url.tf"))
                differences = {name for name in full.namelist() if full.read(name) != scoped.read(name)}
                self.assertEqual(differences, {"regional_providers.tf.json", "schema.yaml"})
                catalog = json.loads(full.read("regional_providers.tf.json"))
                self.assertTrue(catalog["provider"]["oci"])
                self.assertTrue(catalog["module"])
                reduced = json.loads(scoped.read("regional_providers.tf.json"))
                self.assertEqual(set(reduced), {"locals"})
                self.assertEqual(set(reduced["locals"]), set(catalog["locals"]))
                self.assertTrue(all(not value for value in reduced["locals"].values()))
                self.assertIn(b"home-region Audit", scoped.read("schema.yaml"))
                self.assertIn(revision.encode(), scoped.read("compass_package.tf"))
