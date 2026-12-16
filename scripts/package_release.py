"""Create matching Git working directories and Resource Manager release assets."""
import argparse
import hashlib
from pathlib import Path
from zipfile import ZipFile

from build_orm_stack import build

# The original multi-region Git root stays at terraform/ to preserve stack state.
PACKAGES = {
    "terraform": ("compass-stack.zip", {}),
    "home": ("compass-stack-home-region.zip", {"home_region_only": True}),
    "relay": ("compass-regional-audit.zip", {"regional_addon": True}),
    "rollout": ("compass-regional-rollout.zip", {"regional_rollout": True}),
}


def package(revision, assets, deploy):
    assets.mkdir()
    deploy.mkdir()
    checksums = []
    for component, (filename, options) in PACKAGES.items():
        target = assets / filename
        build(revision, target, **options)
        checksums.append(f"{hashlib.sha256(target.read_bytes()).hexdigest()}  {filename}")
        if component == "terraform":
            continue
        root = deploy / component
        with ZipFile(target) as archive:
            archive.extractall(root)
        if component != "rollout":
            # The Git source already contains the checked archive. ZIP-based
            # children keep the versioned module reference from build_orm_stack.
            (root / "compass_package.tf").write_text(
                'module "compass_package" {\n  source = "../../release"\n}\n', encoding="ascii")
    (assets / "SHA256SUMS").write_text("\n".join(checksums) + "\n", encoding="ascii")
    (deploy / "REVISION").write_text(revision + "\n", encoding="ascii")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision")
    parser.add_argument("assets", type=Path)
    parser.add_argument("deploy", type=Path)
    args = parser.parse_args()
    package(args.revision, args.assets, args.deploy)
