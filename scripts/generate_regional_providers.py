import json
from pathlib import Path
from oci.regions import REGIONS

root = Path(__file__).resolve().parents[1] / "terraform"
# Terraform 1.5 requires literal provider references. Keep each instance tied to
# a region name so subscribing to another region cannot move existing resources.
providers = []
modules = {}
regions = sorted(set(REGIONS))
for region in regions:
    key = region.replace("-", "_")
    providers.append({"alias": key, "region": region, "config_file_profile": "${var.oci_config_profile}"})
    for phase in ("foundation", "relay", "connector"):
        args = {
            "source": "./modules/audit_" + phase,
            "providers": {"oci": "oci." + key},
            "count": '${contains(local.audit_regions, "' + region + '") ? 1 : 0}',
            "region": region,
            "settings": "${local.relay_settings}",
        }
        if phase == "relay":
            del args["region"]
            args.update({v: "${module.foundation_" + key + "[0]." + attr + "}" for v, attr in
                         (("app_id", "application_id"), ("bucket", "bucket"), ("archive_name", "archive_name"), ("version_id", "version_id"))})
            args["depends_on"] = ["oci_identity_policy.relay_code"]
        elif phase == "connector":
            args["relay_id"] = "${module.relay_" + key + "[0].relay_id}"
            args["depends_on"] = ["oci_identity_policy.relay_delivery"]
        modules[phase + "_" + key] = args
catalog = {
    "provider": {"oci": providers},
    "module": modules,
    "locals": {
        "relay_catalog": regions,
        **{name: "${merge(" + ", ".join(
            '{for relay in module.' + phase + '_' + region.replace("-", "_") + ' : "' + region + '" => relay.' + attribute + '}'
            for region in regions
        ) + ")}" for name, (phase, attribute) in {
            "relay_applications": ("foundation", "application_id"), "relay_buckets": ("foundation", "bucket"),
            "relay_functions": ("relay", "relay_id"), "relay_connectors": ("connector", "connector_id"),
        }.items()},
    },
}
(root / "regional_providers.tf.json").write_text(json.dumps(catalog, indent=2) + "\n", encoding="utf8")
