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

REPOSITORY = "https://github.com/balajepalli84/oci_Cloud_Compass"
STACKS = "https://cloud.oracle.com/resourcemanager/stacks"
BUTTON = "https://oci-resourcemanager-plugin.plugins.oci.oraclecloud.com/latest/deploy-to-oracle-cloud.svg"


def deployment_page(asset_root):
    """Keep the core, rollout and individual upgrade downloads on one revision."""
    def asset(component):
        return f"{asset_root}/{PACKAGES[component][0]}"

    def button(component, label):
        return f"[![{label}]({BUTTON})]({STACKS}/create?zipUrl={asset(component)})"

    return f"""## Deploy OCI Cloud Compass

Sign in to the target tenancy and select its **home region**. Each deployment button opens Oracle Resource Manager with the matching package selected. Leave **Run apply** unchecked so you can review the plan first.

### First installation

{button("home", "Create the Compass home stack in Oracle Cloud")}

Select the compartment, enter the Identity Domain URL and choose who may access the portal. Use Terraform 1.5.x at the ZIP root. Create the stack, review **Plan** and apply the saved plan with parallelism 1. Open `admin_url` to verify sign-in. Enable scheduled scans and Audit ingestion on that same stack, then plan and apply again.

### Add regional Audit for the first time

{button("rollout", "Create the regional Audit rollout in Oracle Cloud")}

Stay in the home region. Enter the home stack's `regional_audit_registry_bucket` output. Select the regions you want, or leave the selection empty for all eligible subscriptions. Review the plan before applying. If you already have a rollout parent, reapply it to add missing regions.

### Update an existing deployment

**[Open existing stacks in Resource Manager]({STACKS})**

Select the original stack and bookmark its details page for future updates. Keep its state, variables, region and layout. For Git, check the branch and revision before planning. For ZIP, use **Edit stack** with the matching download below. Review the plan for replacements, deletions and IAM changes before applying.

Update the home stack first. Update each existing regional child separately on its original stack. The rollout parent skips registered regions.

[Home ZIP]({asset('home')}) · [Regional relay ZIP]({asset('relay')}) · [Rollout parent ZIP]({asset('rollout')})
"""


def package(revision, assets, deploy):
    assets.mkdir()
    deploy.mkdir()
    checksums = []
    for component, (filename, options) in PACKAGES.items():
        target = assets / filename
        build(revision, target, **options)
        if target.stat().st_size >= 11_000_000:
            raise ValueError(f"{filename} exceeds the Resource Manager upload budget")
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
    root = f"{REPOSITORY}/releases/download/orm-{revision}"
    page = deployment_page(root)
    page += f"\nFor original all-in-one stacks, keep the [single-stack ZIP]({root}/{PACKAGES['terraform'][0]}).\n"
    (deploy / "README.md").write_text(page, encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision")
    parser.add_argument("assets", type=Path)
    parser.add_argument("deploy", type=Path)
    args = parser.parse_args()
    package(args.revision, args.assets, args.deploy)
