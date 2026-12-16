"""Oracle Best Practices groups. Each worker collects only its group's inventory."""
from guard.plugin_api import Violation, scan_check

# The upstream report reuses the CIS flow-log assessment for its SIEM controls.
GROUPS = {
    "siem": ("regional", ("identity_read_compartments", "network_read_network_vcns", "network_read_network_subnets",
             "network_read_network_capturefilters", "logging_read_log_groups_and_logs", "os_read_buckets",
             "sch_read_service_connectors", "unify_network_data", "cis_check_flow_logs", "obp_init_regional_checks",
             "obp_check_audit_log_compartments", "obp_check_subnet_logs", "obp_check_bucket_logs", "obp_check_log_retention")),
    "network": ("regional", ("identity_read_compartments", "network_read_network_map_resources", "network_read_drgs",
                "network_read_drg_attachments", "network_read_fastonnects", "network_read_ip_sec_connections",
                "unify_network_data", "obp_init_regional_checks", "obp_check_networking")),
    "certificates": ("regional", ("identity_read_compartments", "certificates_read_certificates", "obp_check_certificates")),
    "database": ("regional", ("identity_read_compartments", "adb_read_adbs", "obp_check_adbs")),
    "limits": ("regional", ("identity_read_availability_domains", "service_limits_utilization", "obp_check_close_service_limits")),
    "cloud_guard": ("tenancy", ("cloud_guard_read_cloud_guard_configuration", "cloud_guard_read_cloud_guard_targets",
                   "read_cloud_guard_problems", "obp_check_cloud_guard")),
    "governance": ("tenancy", ("budget_read_budgets", "quota_read", "obp_check_budget", "obp_check_quotas")),
    "iam": ("tenancy", ("identity_read_compartments", "identity_read_domains", "identity_read_groups",
            "identity_read_tenancy_policies", "obp_check_policy_statements_in_comp_chains",
            "obp_check_iam_account_lockout", "obp_check_iam_requestable")),
}
PREFIXES = {"siem": ("OBP-SIEM-", "LAM-"), "network": ("OBP-NTW-",), "certificates": ("OBP-CRT-",),
            "database": ("OBP-ADB-",), "limits": ("OBP-GOV-1",), "cloud_guard": ("OBP-CSP-",),
            "governance": ("OBP-GOV-2", "OBP-GOV-3"), "iam": ("IAM-",)}


def register_group(group, scope, stages):
    @scan_check("obp_" + group, scope=scope, sharded=False)
    def assess(ctx):
        from guard.vendor.cis_reports import CIS_Report
        if set(ctx.compartment_ids) != set(ctx.tree.by_id):
            raise ValueError("Oracle Best Practices requires full compartment coverage.")
        errors = set()
        causes = set()

        class Report(CIS_Report):
            def _compass_collection_error(self, collector, exc):
                errors.add(collector)
                # Include only diagnostic fields, never headers or response bodies.
                operation = getattr(exc, "operation_name", None) or collector
                code = getattr(exc, "code", None) or type(exc).__name__
                causes.add(f"{operation}: {code}")

        auth = ctx._oci
        report = Report({**auth.config, "tenancy": ctx.tenancy_id, "region": ctx.home_region}, auth.signer,
                        proxy="", output_bucket="", report_directory=None, report_prefix="", report_summary_json=False,
                        print_to_screen="False", regions_to_run_in=",".join(ctx.subscribed_regions()) if group == "cloud_guard" else ctx.region, raw_data=False, obp=True,
                        redact_output=False, all_resources=False, service_limits=group == "limits")
        report._CIS_Report__identity_read_compartments()
        if ctx.region != ctx.home_region:
            report._CIS_Report__regions.pop(ctx.home_region, None)
        for stage in stages:
            if stage == "identity_read_compartments":
                continue
            if stage == "read_cloud_guard_problems" and report._CIS_Report__cloud_guard_config_status != "ENABLED":
                continue
            if ctx.time_remaining() <= 0:
                raise TimeoutError("Oracle Best Practices inventory timed out")
            getattr(report, "_CIS_Report__" + stage)()
        errors.update(str(record.get("id")) for record in report._CIS_Report__errors)
        if errors:
            reason = ", ".join(sorted(causes))[:130]
            summary = (reason + ". " if reason else "") + ", ".join(sorted(errors))
            raise RuntimeError("Oracle Best Practices inventory incomplete: " + summary[:400])
        for control in report.obp_foundations_checks.values():
            code = control["id"]
            if not code.startswith(PREFIXES[group]) or control["Status"] is not False:
                continue
            yield Violation(control["Title"], resource_id=ctx.tenancy_id, resource_name=ctx.region,
                            compartment_id=ctx.tenancy_id, check=f"{code}.{ctx.region}",
                            details={"control": code, "documentation": control["Documentation"],
                                     "failed_items": len(control["Findings"]), "region": ctx.region})


for _group, (_scope, _stages) in GROUPS.items():
    register_group(_group, _scope, _stages)
