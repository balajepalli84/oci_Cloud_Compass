"""Build the public Resource Manager ZIP from the verified checkout."""
import hashlib
import re
import subprocess
import sys
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]


def build(revision, destination):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Expected a verified release commit SHA")
    files = subprocess.check_output(
        ["git", "ls-files", "-z", "terraform"], cwd=ROOT
    ).decode().rstrip("\0").split("\0")
    digest = (ROOT / "release/compass-console-release.zip.sha256").read_text().strip()
    if hashlib.sha256((ROOT / "release/compass-console-release.zip").read_bytes()).hexdigest() != digest:
        raise ValueError("Application archive checksum mismatch")
    with ZipFile(destination, "w", ZIP_DEFLATED) as archive:
        for name in files:
            path = ROOT / name
            data = path.read_bytes()
            if path.name == "bundled_release.tf":
                text = data.decode()
                start = text.index("  bundled_release_path")
                end = text.index("  bundled_release_name", start)
                text = (text[:start] + "  bundled_release_path   = module.compass_package.archive_path\n"
                        + f'  bundled_release_sha256 = "{digest}"\n' + text[end:])
                data = text.encode()
            elif path.suffix == ".tf":
                data = data.replace(b"${path.module}/../function/guard/db/", b"${path.module}/db/")
                data = data.replace(b"${path.module}/../function/guard/domain_audit_events.json", b"${path.module}/domain_audit_events.json")
            archive.writestr(Path(name).relative_to("terraform").as_posix(), data)
        archive.write(ROOT / "function/guard/domain_audit_events.json", "domain_audit_events.json")
        for name in ("schema.json", "spokes.json"):
            archive.write(ROOT / "function/guard/db" / name, "db/" + name)
        archive.writestr("compass_package.tf", (
            'module "compass_package" {\n'
            '  source = "git::https://github.com/balajepalli84/oci_Cloud_Compass.git'
            f'//release?ref=orm-{revision}&depth=1"\n'
            '}\n'
        ))


if __name__ == "__main__":
    build(sys.argv[1], Path(sys.argv[2]))
