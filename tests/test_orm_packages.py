import hashlib
import io
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from build_orm_stack import build
from package_release import PACKAGES, package


class ResourceManagerPackages(unittest.TestCase):
    def test_release_directories_match_public_packages(self):
        with tempfile.TemporaryDirectory() as tmp:
            assets, deploy = Path(tmp) / "assets", Path(tmp) / "deploy"
            revision = "b" * 40
            package(revision, assets, deploy)
            self.assertEqual((deploy / "REVISION").read_text().strip(), revision)
            page = (deploy / "README.md").read_text(encoding="utf-8")
            links = re.findall(r"\]\((https://cloud\.oracle\.com/[^)]+)\)", page)
            root = f"https://github.com/balajepalli84/oci_Cloud_Compass/releases/download/orm-{revision}/"
            self.assertEqual(len(links), 3)
            for link, component in zip(links[:2], ("home", "rollout")):
                url = urlsplit(link)
                self.assertEqual(url.path, "/resourcemanager/stacks/create")
                self.assertEqual(parse_qs(url.query), {"zipUrl": [root + PACKAGES[component][0]]})
            self.assertEqual(links[2], "https://cloud.oracle.com/resourcemanager/stacks")
            self.assertNotIn("/latest/download/", page)
            sums = (assets / "SHA256SUMS").read_text().splitlines()
            self.assertEqual(len(sums), 4)
            for component, (filename, _) in PACKAGES.items():
                target = assets / filename
                self.assertIn(f"]({root}{filename})", page)
                self.assertIn(f"{hashlib.sha256(target.read_bytes()).hexdigest()}  {filename}", sums)
                if component == "terraform":
                    continue
                with ZipFile(target) as archive:
                    for name in archive.namelist():
                        content = (deploy / component / name).read_bytes()
                        if name == "compass_package.tf":
                            self.assertIn(b'source = "../../release"', content)
                            self.assertIn(revision.encode(), archive.read(name))
                        else:
                            self.assertEqual(content, archive.read(name))

    def test_reject_oversized_stack_before_publication(self):
        def oversized(revision, target, **options):
            with target.open("wb") as output:
                output.truncate(11_000_001)

        with tempfile.TemporaryDirectory() as tmp, patch("package_release.build", oversized):
            with self.assertRaisesRegex(ValueError, "upload budget"):
                package("a" * 40, Path(tmp) / "assets", Path(tmp) / "deploy")

    def test_core_packages_protect_persistent_storage(self):
        for home in (True, False):
            package = io.BytesIO()
            build("c" * 40, package, home_region_only=home)
            with ZipFile(package) as archive:
                files = [archive.read(p).decode() for p in archive.namelist()
                         if "/" not in p and p.endswith(".tf")]
            config = "\n".join(files)
            self.assertNotIn("\r\n", config)
            self.assertIn("retry_duration_seconds = 600", config)
            ddl = re.findall(r'^resource "oci_nosql_(table|index|table_replica)" "\w+" \{(.*?)^\}',
                             config, re.DOTALL | re.MULTILINE)
            self.assertTrue(ddl)
            for kind, block in ddl:
                self.assertEqual(block.count('"sleep 16"'), 2 if kind == "index" else 1)
                self.assertEqual("when       = destroy" in block, kind == "index")
            resources = re.findall(
                r'resource "(oci_nosql_table(?:_replica)?|oci_objectstorage_bucket)" "(\w+)" \{(.*?)^\}',
                config, re.DOTALL | re.MULTILINE)
            protected = {"config", "findings", "history", "audit", "table_audit", "custom",
                         "relay_registry", "page", "v3_evidence"}
            self.assertTrue(protected <= {n for t, n, _ in resources if t == "oci_objectstorage_bucket"})
            self.assertTrue(any(t == "oci_nosql_table" for t, _, _ in resources))
            for kind, name, body in resources:
                if kind != "oci_objectstorage_bucket" or name in protected:
                    self.assertRegex(body, r"prevent_destroy\s*=\s*true", f"{kind}.{name}")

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

    def test_rollout_embeds_exact_child_and_only_one_home_provider(self):
        with tempfile.TemporaryDirectory() as tmp:
            package = Path(tmp) / "rollout.zip"
            revision = "c" * 40
            build(revision, package, regional_rollout=True)
            with ZipFile(package) as parent:
                self.assertEqual(set(parent.namelist()), {"main.tf", "schema.yaml", "relay.zip",
                                                         ".terraform.lock.hcl", "rollout.py", "release.json", "relay-previous.zip"})
                self.assertEqual(parent.read("main.tf").count(b'provider "oci"'), 1)
                self.assertEqual(json.loads(parent.read("release.json"))["revision"], revision)
                metadata = json.loads(parent.read("release.json"))
                for child_config in metadata["children"].values():
                    with ZipFile(io.BytesIO(parent.read(child_config["zip"]))) as pinned_child:
                        self.assertIn(child_config["revision"].encode(), pinned_child.read("compass_package.tf"))
                with ZipFile(io.BytesIO(parent.read("relay.zip"))) as child:
                    self.assertIn(revision.encode(), child.read("compass_package.tf"))
                    self.assertEqual(child.read("main.tf").count(b'provider "oci"'), 2)

    def test_home_preflight_covers_every_core_function_and_top_level_table(self):
        with tempfile.TemporaryDirectory() as tmp:
            package = Path(tmp) / "home.zip"
            build("a" * 40, package, home_region_only=True)
            with ZipFile(package) as archive:
                files = [archive.read(p).decode() for p in archive.namelist()
                         if "/" not in p and p.endswith(".tf")]
                declarations = "\n".join(files)
                guard = archive.read("capacity_preflight.tf").decode()
                functions = re.findall(r'resource "oci_functions_function" "(\w+)"', declarations)
                tables = re.findall(r'resource "oci_nosql_table" "(\w+)"', declarations)
                for name in functions:
                    resource = re.escape(f"oci_functions_function.{name}")
                    self.assertRegex(guard, rf"(?:{resource}|values\({resource}\))\[\*\]\.display_name")
                for name in set(tables) - {"v3_child", "v3_grandchild"}:
                    self.assertRegex(guard, rf"oci_nosql_table\.{name}\b")
                self.assertIn("condition     = length(local.shortages) == 0", guard)

    def test_home_package_omits_remote_providers_and_preserves_application(self):
        with tempfile.TemporaryDirectory() as tmp:
            standard, home = (Path(tmp) / name for name in ("standard.zip", "home.zip"))
            revision = "a" * 40
            build(revision, standard)
            build(revision, home, home_region_only=True)
            with ZipFile(standard) as full, ZipFile(home) as scoped:
                self.assertEqual(set(scoped.namelist()) - set(full.namelist()), {"regional_deploy_url.tf"})
                self.assertIn((revision + "/compass-regional-rollout.zip").encode(), scoped.read("regional_deploy_url.tf"))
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
