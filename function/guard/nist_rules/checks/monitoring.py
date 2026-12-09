"""NIST AU (audit), SI (monitoring, flaw remediation, integrity) and RA-5 (vulnerability scanning) checks."""
from __future__ import annotations

import re

import oci

from ...cis_rules import sources
from .common import _cached, _compartments, _search, days_since, path_covers
from .registry import Violation, resource, scan, setting



# ---------------------------------------------------------------- AU-6, AU-11 audit export and retention
def audit_connectors(ctx, region: str) -> list[dict]:
    """ACTIVE Connector Hub connectors in the region that read an _Audit log group: {id, name, target}."""
    def load():
        sch = ctx.client(oci.sch.ServiceConnectorClient, region=region)
        out = []
        for found in _search(ctx, region, "query serviceconnector resources"):
            if (found.lifecycle_state or "").upper() != "ACTIVE":
                continue
            conn = sch.get_service_connector(found.identifier).data
            source = conn.source
            root_subtree = any(getattr(s, "log_group_id", None) == "_Audit_Include_Subcompartment" and
                               s.compartment_id == ctx.tenancy_id and not getattr(s, "log_id", None)
                               for s in (getattr(source, "log_sources", None) or []))
            destination = str(getattr(conn.target, "kind", "")).lower()
            filtered = any(getattr(task, "kind", "") == "logRule" for task in (getattr(conn, "tasks", None) or []))
            if (getattr(source, "kind", None) == "logging" and root_subtree and not filtered
                    and destination in {"streaming", "objectstorage", "logginganalytics"}):
                out.append({"id": conn.id, "target": destination, "bucket": getattr(conn.target, "bucket", None),
                            "namespace": getattr(conn.target, "namespace", None)})
        return out
    return _cached(ctx, "nist_audit_connectors", region, load)


@scan("AU-6.1")
def check_au_6_1(ctx):
    """Each region's Audit log is exported by an active Connector Hub connector."""
    if not audit_connectors(ctx, ctx.region):
        return Violation(f"No active connector exports unfiltered tenancy-wide Audit logs to Streaming, Object Storage or Logging Analytics in {ctx.region}", resource_id=ctx.tenancy_id,
                         resource_name=f"Audit log ({ctx.region})", compartment_id=ctx.tenancy_id, check=ctx.region)


def _locked_retention(rule):
    age = days_since(rule.time_rule_locked)
    return age is not None and age >= 0


@scan("AU-11.1")
def check_au_11_1(ctx):
    """Verify a locked retention period on an actual Audit archive destination."""
    minimum = int(setting(ctx, "AU-11.1", "min_days"))
    archives = [c for c in audit_connectors(ctx, ctx.region) if c["target"] == "objectstorage"]
    failures = []
    for archive in archives:
        storage = ctx.client(oci.object_storage.ObjectStorageClient, region=ctx.region)
        namespace = archive["namespace"] or storage.get_namespace().data
        rules = ctx.list_all(storage.list_retention_rules, namespace, archive["bucket"])
        for rule in rules:
            if not _locked_retention(rule):
                continue
            duration = rule.duration
            if duration is None:
                return
            factor = {"DAYS": 1, "YEARS": 365}.get(duration.time_unit)
            if factor and duration.time_amount * factor >= minimum:
                return
        failures.append(archive["bucket"])
    return Violation(f"No verified Audit archive with at least {minimum} days of locked retention in {ctx.region}",
                     resource_id=ctx.tenancy_id, resource_name=f"Audit archive ({ctx.region})",
                     compartment_id=ctx.tenancy_id, check=ctx.region,
                     details={"min_days": minimum, "archive_buckets_checked": failures})


# ---------------------------------------------------------------- AU-9 protection of log buckets
@resource("AU-9.1", "object_storage_bucket")
def check_au_9_1(bucket, ctx):
    """Log and evidence buckets (name_regex) have a (locked) retention rule."""
    if not re.search(setting(ctx, "AU-9.1", "name_regex"), bucket.get("name") or ""):
        return None
    storage = ctx.client(oci.object_storage.ObjectStorageClient, region=bucket.get("region"))
    rules = ctx.list_all(storage.list_retention_rules, bucket["namespace"], bucket["name"])
    if not rules:
        return Violation(f"Log bucket {bucket['name']} has no retention rule; objects can be deleted")
    if setting(ctx, "AU-9.1", "require_locked") and not any(_locked_retention(r) for r in rules):
        return Violation(f"Log bucket {bucket['name']} has retention rules but none is locked",
                         details={"rules": [r.display_name for r in rules]})


# ---------------------------------------------------------------- AU-12 log generation
def _has_log(ctx, region, service, resource_key, category) -> bool:
    return any(log["service"] == service and log["resource"] == resource_key and log["category"] == category
               for log in sources.service_logs(ctx, region))


@resource("AU-12.1", "load_balancer")
def check_au_12_1(lb, ctx):
    """Load balancers (public ones by default) write access logs."""
    if setting(ctx, "AU-12.1", "public_only") and not lb.get("is_public"):
        return None
    if not _has_log(ctx, lb.get("region") or ctx.region, "loadbalancer", lb["id"], "access"):
        return Violation(f"Load balancer {lb['name']} has no access log")


@resource("AU-12.2", "object_storage_bucket")
def check_au_12_2(bucket, ctx):
    """Sensitive buckets (name_regex) log read access."""
    if not re.search(setting(ctx, "AU-12.2", "name_regex"), bucket.get("name") or ""):
        return None
    if not _has_log(ctx, bucket.get("region") or ctx.region, "objectstorage", bucket["name"], "read"):
        return Violation(f"Bucket {bucket['name']} has no read-access log")


# ---------------------------------------------------------------- SI-4 Cloud Guard coverage
@scan("SI-4.1", scope="tenancy")
def check_si_4_1(ctx):
    """When Cloud Guard is enabled, an active target covers the root compartment."""
    region = sources.cloud_guard_reporting_region(ctx)
    cg = ctx.client(oci.cloud_guard.CloudGuardClient, region=region)
    if cg.get_configuration(ctx.tenancy_id).data.status != "ENABLED":
        return None  # CIS 4.14 reports a disabled Cloud Guard.
    targets = ctx.list_all(cg.list_targets, ctx.tenancy_id, compartment_id_in_subtree=True,
                           access_level="ACCESSIBLE", lifecycle_state="ACTIVE")
    if not any(t.target_resource_id == ctx.tenancy_id for t in targets):
        return Violation("Cloud Guard has no active target on the root compartment", resource_id=ctx.tenancy_id,
                         resource_name="Cloud Guard", compartment_id=ctx.tenancy_id,
                         details={"targets": [t.display_name for t in targets], "reporting_region": region})


# ---------------------------------------------------------------- SI-2, SI-7 Kubernetes
def supported_kubernetes_versions(ctx, region: str) -> set[str]:
    def load():
        ce = ctx.client(oci.container_engine.ContainerEngineClient, region=region)
        return set(ce.get_cluster_options("all").data.kubernetes_versions or [])
    return _cached(ctx, "nist_k8s_versions", region, load)


@resource("SI-2.1", "oke_cluster")
def check_si_2_1(cluster, ctx):
    """OKE clusters run a Kubernetes version OKE still supports."""
    supported = supported_kubernetes_versions(ctx, cluster.get("region") or ctx.region)
    version = cluster.get("kubernetes_version")
    if supported and version and version not in supported:
        return Violation(f"OKE cluster {cluster['name']} runs unsupported Kubernetes {version}",
                         details={"version": version, "supported": sorted(supported)})


@resource("SI-7.1", "oke_cluster")
def check_si_7_1(cluster, ctx):
    """OKE clusters enforce an image signature verification policy."""
    ce = ctx.client(oci.container_engine.ContainerEngineClient, region=cluster.get("region"))
    policy = ce.get_cluster(cluster["id"]).data.image_policy_config
    if not (policy and policy.is_policy_enabled):
        return Violation(f"OKE cluster {cluster['name']} does not verify container image signatures")


# ---------------------------------------------------------------- RA-5 vulnerability scanning
def host_scan_targets(ctx, region: str) -> list[dict]:
    """ACTIVE Vulnerability Scanning host targets in the region: {name, compartment_path, instance_ids}."""
    def load():
        vss = ctx.client(oci.vulnerability_scanning.VulnerabilityScanningClient, region=region)
        out = []
        for cid in _compartments(ctx):
            for summary in ctx.list_all(vss.list_host_scan_targets, compartment_id=cid):
                if summary.lifecycle_state != "ACTIVE":
                    continue
                target = vss.get_host_scan_target(summary.id).data
                out.append({"name": target.display_name, "instance_ids": list(target.instance_ids or []),
                            "compartment_path": ctx.compartment_path(target.target_compartment_id)})
        return out
    return _cached(ctx, "nist_vss_targets", region, load)


@resource("RA-5.1", "compute_instance")
def check_ra_5_1(instance, ctx):
    """Running instances are under a Vulnerability Scanning host target."""
    if instance.get("lifecycle_state") not in (None, "RUNNING"):
        return None
    targets = host_scan_targets(ctx, instance.get("region") or ctx.region)
    covered = any(instance["id"] in t["instance_ids"] if t["instance_ids"]
                  else path_covers(t["compartment_path"], instance.get("compartment_path")) for t in targets)
    if not covered:
        return Violation(f"Instance {instance['name']} is not covered by any vulnerability scanning target",
                         details={"compartment_path": instance.get("compartment_path"),
                                  "targets_in_region": [t["name"] for t in targets]})
