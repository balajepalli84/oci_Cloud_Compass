"""Build the public Resource Manager ZIP from the verified checkout."""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]


def build(revision, destination, *, home_region_only=False, regional_addon=False):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Expected a verified release commit SHA")
    files = subprocess.check_output(
        ["git", "ls-files", "-z", "terraform"], cwd=ROOT
    ).decode().rstrip("\0").split("\0")
    digest = (ROOT / "release/compass-console-release.zip.sha256").read_text().strip()
    if hashlib.sha256((ROOT / "release/compass-console-release.zip").read_bytes()).hexdigest() != digest:
        raise ValueError("Application archive checksum mismatch")
    with ZipFile(destination, "w", ZIP_DEFLATED) as archive:
        if regional_addon:
            for name in ("main.tf", "schema.yaml"):
                archive.write(ROOT / "regional-addon" / name, name)
            files = [name for name in files if name.startswith("terraform/modules/") or name == "terraform/.terraform.lock.hcl"]
        for name in files:
            path = ROOT / name
            data = path.read_bytes()
            if regional_addon and path.name == ".terraform.lock.hcl":
                blocks = re.findall(rb'provider "registry\.terraform\.io/oracle/oci" \{[^}]+\}', data)
                if len(blocks) != 1:
                    raise ValueError("Expected one OCI provider lock entry")
                data = blocks[0] + b"\n"
            elif home_region_only and path.name == "regional_providers.tf.json":
                data = json.dumps({"locals": {
                    "relay_catalog": [], "relay_applications": {}, "relay_buckets": {},
                    "relay_functions": {}, "relay_connectors": {},
                }}).encode()
            elif home_region_only and path.name == "schema.yaml":
                data = data.replace(b"\r\n", b"\n")
                data = data.replace(b"title: OCI Cloud Compass\n", b"title: OCI Cloud Compass (home-region Audit)\n")
                data = data.replace(b"  - title: Regional Audit coverage (optional)",
                                    b"  - title: Regional Audit coverage (home region only)\n    visible: false")
            elif path.name == "bundled_release.tf":
                text = data.decode()
                start = text.index("  bundled_release_path")
                end = text.index("  bundled_release_name", start)
                text = (text[:start] + "  bundled_release_path   = module.compass_package.archive_path\n"
                        + f'  bundled_release_sha256 = "{digest}"\n' + text[end:])
                data = text.encode()
            elif path.suffix == ".tf":
                data = data.replace(b"${path.module}/../function/guard/db/", b"${path.module}/db/")
            archive.writestr(Path(name).relative_to("terraform").as_posix(), data)
        for name in (() if regional_addon else ("schema.json", "spokes.json")):
            archive.write(ROOT / "function/guard/db" / name, "db/" + name)
        if home_region_only:
            relay_zip = f"https://github.com/balajepalli84/oci_Cloud_Compass/releases/download/orm-{revision}/compass-regional-audit.zip"
            archive.writestr("regional_deploy_url.tf", (
                'output "regional_audit_deploy_url" {\n'
                '  description = "Open a regional add-on stack pinned to this core release."\n'
                '  value = length(oci_objectstorage_bucket.relay_registry) > 0 ? '
                f'"https://cloud.oracle.com/resourcemanager/stacks/create?region=${{var.region}}&zipUrl={relay_zip}" : null\n'
                '}\n'
            ))
        archive.writestr("compass_package.tf", (
            'module "compass_package" {\n'
            '  source = "git::https://github.com/balajepalli84/oci_Cloud_Compass.git'
            f'//release?ref=orm-{revision}&depth=1"\n'
            '}\n'
        ))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision")
    parser.add_argument("destination", type=Path)
    kind = parser.add_mutually_exclusive_group()
    kind.add_argument("--regional-addon", action="store_true", help="Package a single-region Audit relay")
    kind.add_argument("--home-region-only", action="store_true",
                        help="Package a fresh install with Audit collection in the tenancy home region only")
    args = parser.parse_args()
    build(args.revision, args.destination, home_region_only=args.home_region_only, regional_addon=args.regional_addon)
