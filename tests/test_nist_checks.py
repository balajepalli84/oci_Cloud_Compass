"""One failing and one passing case for every NIST 800-53 rule, without OCI (SDK clients are faked)."""
import base64
import gzip
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace as NS

import oci
import pytest

from guard.cis_rules import sources
from guard.nist_rules import catalog
from guard.nist_rules.catalog import CATALOG, plugin_name
from guard.nist_rules.checks import CHECKS
from guard.nist_rules.checks.common import parse_statement, subjects
from guard.plugin_api import RESOURCE_CHECKS, SCAN_CHECKS
from guard.plugins import normalize
from guard import plugins
from guard.ruleset import validate

HOME = "us-ashburn-1"
TENANCY = "ocid1.tenancy.oc1..t"
NOW = datetime.now(timezone.utc)
TESTED: set[str] = set()


def iso(days_ago):
    return (NOW - timedelta(days=days_ago)).isoformat()


class Ctx:
    """The parts of PluginContext the checks use. `apis` maps an SDK client class to an object with its methods."""

    def __init__(self, apis=None, settings=None, compartments=(TENANCY,)):
        self.tenancy_id, self.home_region, self.region = TENANCY, HOME, HOME
        self.settings = settings or {}
        self.compartment_ids = list(compartments)
        self.tree = NS(by_id={TENANCY: NS(path="/"), "ocid1.compartment.oc1..prod": NS(path="/prod")})
        self.apis = apis or {}

    def client(self, cls, region=None, **kw):
        return self.apis[cls]

    def list_all(self, fn, *a, **kw):
        data = fn(*a, **kw).data
        return data if isinstance(data, list) else data.items

    def compartment_path(self, cid):
        node = self.tree.by_id.get(cid)
        return node.path if node else None


def resp(data):
    return NS(data=data)


@pytest.fixture(autouse=True)
def clean_cache():
    sources._cache.clear()
    yield
    sources._cache.clear()


def run(key, item=None, ctx=None):
    TESTED.add(key)
    ctx = ctx or Ctx()
    name = plugin_name(key)
    if item is None:
        return normalize(SCAN_CHECKS[name].fn(ctx))
    return normalize(RESOURCE_CHECKS[name].fn({"id": "ocid1.x", "name": "x", "region": HOME,
                                               "compartment_id": TENANCY, **item}, ctx))


# ---------------------------------------------------------------- catalog and parser
def test_catalog_is_consistent():
    assert catalog.validate() == []
    assert set(CHECKS) == set(CATALOG)
    assert all(entry.get("verify") for entry in CATALOG.values())


def test_generated_rules_validate():
    from guard.cis_rules.catalog import rules as cis_rules
    from guard.cis_rules.checks import CHECKS as CIS
    doc = {"version": "1.0", "rules": catalog.rules(CHECKS) + cis_rules(CIS)}
    plugins.load_all()
    assert validate(doc) == []


def test_statement_parser():
    s = parse_statement("Allow group 'Default'/'NetAdmins', group Ops to manage virtual-network-family in compartment Prod "
                        "where request.region = 'iad'")
    assert s["subjects"] == [("group", "NetAdmins"), ("group", "Ops")]
    assert (s["verb"], s["resource"], s["location"], s["tenancy"]) == ("manage", "virtual-network-family", "compartment Prod", False)
    assert s["where"] == "request.region = 'iad'"
    assert parse_statement("Allow any-user to {OBJECT_READ, OBJECT_INSPECT} in tenancy")["permissions"] == ["OBJECT_READ", "OBJECT_INSPECT"]
    assert subjects("dynamic-group id ocid1.dynamicgroup.oc1..a") == [("dynamic-group", "ocid1.dynamicgroup.oc1..a")]


# ---------------------------------------------------------------- AC
def test_ac_2_1():
    user = {"is_federated": False, "can_use_console_password": True, "time_created": iso(400)}
    assert run("AC-2.1", {**user, "last_successful_login_time": iso(120)})
    assert run("AC-2.1", {**user, "last_successful_login_time": None})
    assert not run("AC-2.1", {**user, "last_successful_login_time": iso(5)})
    assert not run("AC-2.1", {**user, "last_successful_login_time": iso(120), "is_federated": True})
    assert not run("AC-2.1", {**user, "last_successful_login_time": iso(120)}, Ctx(settings={"inactive_days": 180}))
    assert run("AC-2.1", {**user, "last_successful_login_time": iso(120), "is_tenancy_admin": True})[0].severity == "HIGH"


def test_ac_2_2():
    assert run("AC-2.2", {"group_names": []})
    assert not run("AC-2.2", {"group_names": ["Ops"]})


def test_ac_3_1():
    store = NS(list_preauthenticated_requests=lambda ns, b: resp([
        NS(id="p1", name="old", access_type="ObjectRead", time_expires=NOW + timedelta(days=400), object_name="a"),
        NS(id="p2", name="rw", access_type="AnyObjectReadWrite", time_expires=NOW + timedelta(days=31), object_name=None),
        NS(id="p3", name="ok", access_type="ObjectRead", time_expires=NOW + timedelta(days=2), object_name="b"),
        NS(id="p4", name="gone", access_type="AnyObjectReadWrite", time_expires=NOW - timedelta(days=1), object_name=None)]))
    found = run("AC-3.1", {"namespace": "ns", "active_par_count": 4}, Ctx({oci.object_storage.ObjectStorageClient: store}))
    assert [(v.check, v.severity) for v in found] == [("p1", None), ("p2", "HIGH")]
    assert not run("AC-3.1", {"namespace": "ns", "active_par_count": 0})



def test_par_prefix_and_expiry_boundary(monkeypatch):
    from guard.nist_rules.checks import data
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW
    monkeypatch.setattr(data, "datetime", Clock)
    def evaluate(access, expires, target):
        par = NS(id="opaque+/=", name="sample", access_type=access, time_expires=expires, object_name=target)
        storage = NS(list_preauthenticated_requests=lambda ns, bucket: resp([par]))
        return run("AC-3.1", {"namespace": "ns", "active_par_count": 1},
                   Ctx({oci.object_storage.ObjectStorageClient: storage}))
    soon = NOW + timedelta(hours=1)
    assert not evaluate("AnyObjectRead", soon, "exports/")
    assert not evaluate("AnyObjectWrite", soon, "exports/")
    assert not evaluate("AnyObjectReadWrite", soon, None)
    assert not evaluate("AnyObjectRead", soon, None)
    assert not evaluate("ObjectRead", NOW + timedelta(days=30), "item")
    assert evaluate("ObjectRead", NOW + timedelta(days=30, seconds=1), "item")
    assert not evaluate("AnyObjectWrite", NOW, None)

def test_ac_3_2():
    repos = NS(list_container_repositories=lambda compartment_id: resp(NS(items=[
        NS(id="r1", display_name="app", is_public=True, lifecycle_state="AVAILABLE", image_count=3),
        NS(id="r2", display_name="priv", is_public=False, lifecycle_state="AVAILABLE", image_count=1)])))
    assert [v.resource_id for v in run("AC-3.2", ctx=Ctx({oci.artifacts.ArtifactsClient: repos}))] == ["r1"]


def _policies(*statements):
    return NS(list_policies=lambda cid: resp([NS(name="p", lifecycle_state="ACTIVE", statements=list(statements))]
                                             if cid == TENANCY else []))


def test_ac_5_1():
    bad = _policies("Allow group SecOps to manage policies in tenancy", "Allow group SecOps to manage log-groups in tenancy",
                    "Allow group Administrators to manage vaults in tenancy", "Allow group Administrators to manage users in tenancy")
    found = run("AC-5.1", ctx=Ctx({oci.identity.IdentityClient: bad}))
    assert [v.check for v in found] == ["SecOps"]
    good = _policies("Allow group IAM to manage policies in tenancy", "Allow group Sec to manage keys in tenancy")
    assert not run("AC-5.1", ctx=Ctx({oci.identity.IdentityClient: good}))


def test_ac_6_1():
    assert run("AC-6.1", {"is_admin_group": True, "member_count": 5})
    assert not run("AC-6.1", {"is_admin_group": True, "member_count": 2})
    assert not run("AC-6.1", {"is_admin_group": False, "member_count": 50})


def test_ac_6_2():
    assert run("AC-6.2", {"statements": ["Allow any-user to manage buckets in tenancy"]})
    assert run("AC-6.2", {"statements": ["Allow any-group to {OBJECT_CREATE} in compartment x"]})
    assert not run("AC-6.2", {"statements": ["Allow any-user to manage buckets in tenancy where request.principal.type = 'fnfunc'"]})
    assert not run("AC-6.2", {"statements": ["Allow any-user to read buckets in tenancy"]})


def test_ac_6_3():
    assert run("AC-6.3", {"statements": ["Allow dynamic-group apps to manage all-resources in compartment prod"]})
    assert run("AC-6.3", {"statements": ["Allow dynamic-group apps to manage policies in tenancy"]})
    assert not run("AC-6.3", {"statements": ["Allow dynamic-group apps to manage objects in compartment prod"]})


def test_ac_6_4():
    assert run("AC-6.4", {"statements": ["Allow group HelpDesk to manage policies in tenancy"]})
    assert run("AC-6.4", {"statements": ["Allow any-user to manage dynamic-groups in tenancy where request.principal.id = 'x'"]})
    assert not run("AC-6.4", {"statements": ["Allow group Administrators to manage policies in tenancy"]})
    assert not run("AC-6.4", {"statements": ["Allow group HelpDesk to manage policies in compartment sandbox"]})
    assert not run("AC-6.4", {"name": "Tenant Admin Policy", "statements": ["Allow group X to manage policies in tenancy"]})


def test_ac_20_1():
    assert run("AC-20.1", {"statements": ["Endorse group Ops to read objects in tenancy Partner"]})[0].severity is None
    assert run("AC-20.1", {"statements": ["Admit group X of tenancy P to manage all-resources in tenancy"]})[0].severity == "HIGH"
    assert not run("AC-20.1", {"statements": ["Allow group Ops to read objects in tenancy"]})


# ---------------------------------------------------------------- IA
def test_ia_5_1():
    assert run("IA-5.1", {"time_of_expiry": None, "rotation_status": None, "next_rotation_time": None})
    assert not run("IA-5.1", {"time_of_expiry": None, "rotation_status": "ENABLED"})
    assert not run("IA-5.1", {"time_of_expiry": iso(-90)})


def test_ia_5_2():
    assert run("IA-5.2", {"time_of_expiry": iso(-10)})[0].severity is None
    assert run("IA-5.2", {"time_of_expiry": iso(3)})[0].severity == "HIGH"
    assert not run("IA-5.2", {"time_of_expiry": iso(-200)})


def test_ia_5_3():
    script = "#!/bin/bash\nexport DB_PASSWORD=Sup3rS3cret!\n"
    user_data = base64.b64encode(gzip.compress(script.encode())).decode()
    compute = NS(list_instances=lambda cid: resp([
        NS(id="i1", display_name="web", lifecycle_state="RUNNING", metadata={"user_data": user_data,
           "ssh_authorized_keys": "ssh-rsa AAAA"}, extended_metadata={}),
        NS(id="i2", display_name="clean", lifecycle_state="RUNNING",
           metadata={"user_data": base64.b64encode(b"echo $DB_PASSWORD").decode()}, extended_metadata={"a": {"b": 1}})]))
    found = run("IA-5.3", ctx=Ctx({oci.core.ComputeClient: compute}))
    assert [v.resource_id for v in found] == ["i1"]
    assert "Sup3r" not in json.dumps(found[0].details)


def test_ia_5_4():
    fn = NS(list_applications=lambda cid, **k: resp([NS(id="a1", display_name="app")]),
            get_application=lambda i: resp(NS(config={"DB_SECRET_OCID": "ocid1.vaultsecret.oc1..x"})),
            list_functions=lambda app, **k: resp([NS(id="f1", display_name="fn"), NS(id="f2", display_name="ok")]),
            get_function=lambda i: resp(NS(config={"API_TOKEN": "abcd1234efgh"} if i == "f1" else {"REGION": "iad"})))
    assert [v.resource_id for v in run("IA-5.4", ctx=Ctx({oci.functions.FunctionsManagementClient: fn}))] == ["f1"]


# ---------------------------------------------------------------- AU, SI, RA
def _search_returns(monkeypatch, items):
    from guard.nist_rules.checks import monitoring
    monkeypatch.setattr(monitoring, "_search", lambda ctx, region, q: items)


def test_au_6_1(monkeypatch):
    _search_returns(monkeypatch, [NS(identifier="c1", lifecycle_state="ACTIVE")])
    audit = NS(id="c1", display_name="siem", target=NS(kind="streaming"),
               source=NS(kind="logging", log_sources=[NS(log_group_id="_Audit_Include_Subcompartment")]))
    other = NS(id="c1", display_name="x", target=NS(kind="streaming"), source=NS(kind="logging", log_sources=[NS(log_group_id="ocid1.loggroup")]))
    assert not run("AU-6.1", ctx=Ctx({oci.sch.ServiceConnectorClient: NS(get_service_connector=lambda i: resp(audit))}))
    sources._cache.clear()
    assert run("AU-6.1", ctx=Ctx({oci.sch.ServiceConnectorClient: NS(get_service_connector=lambda i: resp(other))}))


def test_au_9_1():
    def store(rules):
        return Ctx({oci.object_storage.ObjectStorageClient: NS(list_retention_rules=lambda ns, b: resp(NS(items=rules)))})
    bucket = {"name": "audit-archive", "namespace": "ns"}
    assert run("AU-9.1", bucket, store([]))
    assert run("AU-9.1", bucket, store([NS(display_name="r", time_rule_locked=None)]))
    assert run("AU-9.1", bucket, store([NS(display_name="r", time_rule_locked=NOW + timedelta(days=2))]))
    assert not run("AU-9.1", bucket, store([NS(display_name="r", time_rule_locked=NOW)]))
    assert not run("AU-9.1", {"name": "web-assets", "namespace": "ns"}, store([]))


def test_au_11_1():
    def audit(days):
        return Ctx({oci.audit.AuditClient: NS(get_configuration=lambda compartment_id: resp(NS(retention_period_days=days)))})
    assert run("AU-11.1", ctx=audit(90))
    assert not run("AU-11.1", ctx=audit(365))


def _logs(monkeypatch, logs):
    monkeypatch.setattr(sources, "service_logs", lambda ctx, region: logs)


def test_au_12_1(monkeypatch):
    _logs(monkeypatch, [{"service": "loadbalancer", "resource": "ocid1.lb", "category": "access"}])
    assert not run("AU-12.1", {"id": "ocid1.lb", "is_public": True})
    assert run("AU-12.1", {"id": "ocid1.other", "is_public": True})
    assert not run("AU-12.1", {"id": "ocid1.other", "is_public": False})


def test_au_12_2(monkeypatch):
    _logs(monkeypatch, [{"service": "objectstorage", "resource": "hr-files", "category": "read"}])
    assert not run("AU-12.2", {"name": "hr-files"})
    assert run("AU-12.2", {"name": "finance-exports"})
    assert not run("AU-12.2", {"name": "web-assets"})


def test_si_4_1(monkeypatch):
    monkeypatch.setattr(sources, "cloud_guard_reporting_region", lambda ctx: HOME)

    def cg(status, targets):
        return Ctx({oci.cloud_guard.CloudGuardClient: NS(get_configuration=lambda t: resp(NS(status=status)),
                                                         list_targets=lambda *a, **k: resp(NS(items=targets)))})
    root = NS(target_resource_id=TENANCY, display_name="root")
    assert run("SI-4.1", ctx=cg("ENABLED", [NS(target_resource_id="ocid1.compartment.oc1..prod", display_name="prod")]))
    assert not run("SI-4.1", ctx=cg("ENABLED", [root]))
    assert not run("SI-4.1", ctx=cg("DISABLED", []))


def test_si_2_1():
    ctx = Ctx({oci.container_engine.ContainerEngineClient: NS(get_cluster_options=lambda i: resp(NS(kubernetes_versions=["v1.31.1", "v1.32.1"])))})
    assert run("SI-2.1", {"kubernetes_version": "v1.28.2"}, ctx)
    assert not run("SI-2.1", {"kubernetes_version": "v1.32.1"}, ctx)


def test_si_7_1():
    def ce(enabled):
        return Ctx({oci.container_engine.ContainerEngineClient: NS(get_cluster=lambda i: resp(NS(image_policy_config=NS(is_policy_enabled=enabled))))})
    finding, = run("SI-7.1", {}, ce(False))
    assert finding.details["image_policy_config"] == {"is_policy_enabled": False}
    missing = Ctx({oci.container_engine.ContainerEngineClient: NS(get_cluster=lambda i: resp(NS(image_policy_config=None)))})
    finding, = run("SI-7.1", {}, missing)
    assert finding.details["image_policy_config"] is None
    assert not run("SI-7.1", {}, ce(True))


def test_ra_5_1():
    targets = [NS(id="t1", lifecycle_state="ACTIVE")]
    vss = NS(list_host_scan_targets=lambda compartment_id: resp(NS(items=targets if compartment_id == TENANCY else [])),
             get_host_scan_target=lambda i: resp(NS(display_name="prod", instance_ids=[],
                                                    target_compartment_id="ocid1.compartment.oc1..prod")))
    ctx = Ctx({oci.vulnerability_scanning.VulnerabilityScanningClient: vss})
    assert not run("RA-5.1", {"compartment_path": "/prod/web", "lifecycle_state": "RUNNING"}, ctx)
    assert run("RA-5.1", {"compartment_path": "/dev", "lifecycle_state": "RUNNING"}, ctx)
    assert not run("RA-5.1", {"compartment_path": "/dev", "lifecycle_state": "STOPPED"}, ctx)


# ---------------------------------------------------------------- CM, SC network
def rule(source="0.0.0.0/0", protocol="tcp", lo=0, hi=65535):
    return {"source": source, "protocol": protocol, "port_min": lo, "port_max": hi}


def test_cm_7_1():
    assert run("CM-7.1", {"resource_type": "network_security_group", "ingress_rules": [rule(lo=1521, hi=1522)]})
    assert run("CM-7.1", {"resource_type": "security_list", "ingress_rules": [rule(lo=3000, hi=4000)]})   # covers 3306
    assert not run("CM-7.1", {"ingress_rules": [rule(lo=443, hi=443)]})
    assert not run("CM-7.1", {"ingress_rules": [rule(source="10.0.0.0/8", lo=1521, hi=1521)]})
    assert not run("CM-7.1", {"ingress_rules": [rule()]})            # full range is SC-7.1


def test_sc_7_1():
    assert run("SC-7.1", {"ingress_rules": [rule()]})
    assert run("SC-7.1", {"ingress_rules": [rule(protocol="all", lo=None, hi=None)]})
    assert not run("SC-7.1", {"ingress_rules": [rule(lo=443, hi=443)]})
    assert not run("SC-7.1", {"ingress_rules": [rule(protocol="icmp")]})


def test_sc_7_2():
    assert run("SC-7.2", {"has_public_ip": True, "public_ips": ["1.2.3.4"]})
    assert not run("SC-7.2", {"has_public_ip": True, "name": "bastion-1"}, Ctx(settings={"allow_name_regex": "^bastion"}))
    assert not run("SC-7.2", {"has_public_ip": False})


def test_sc_7_3_and_7_4():
    assert run("SC-7.3", {"subnet_is_public": True}) and not run("SC-7.3", {"subnet_is_public": False})
    assert run("SC-7.4", {"has_public_endpoint": True}) and not run("SC-7.4", {"has_public_endpoint": False})


def test_sc_7_5():
    assert run("SC-7.5", {"egress_rules": [{"destination": "0.0.0.0/0", "protocol": "all"}]})
    assert not run("SC-7.5", {"egress_rules": [{"destination": "0.0.0.0/0", "protocol": "tcp", "port_min": 443, "port_max": 443}]})


def test_sc_7_6():
    waf = NS(list_web_app_firewalls=lambda cid: resp(NS(items=[NS(lifecycle_state="ACTIVE", load_balancer_id="lb-ok")])))
    ctx = Ctx({oci.waf.WafClient: waf})
    assert run("SC-7.6", {"id": "lb-bad", "is_public": True}, ctx)
    assert not run("SC-7.6", {"id": "lb-ok", "is_public": True}, ctx)
    assert not run("SC-7.6", {"id": "lb-bad", "is_public": False}, ctx)


def test_sc_8_1_and_8_2():
    assert run("SC-8.1", {"has_unencrypted_listener": True, "listeners": [{"name": "http", "ssl_enabled": False}]})
    assert not run("SC-8.1", {"has_unencrypted_listener": False})
    assert run("SC-8.2", {"is_publicly_accessible": True, "is_mtls_connection_required": False})
    assert not run("SC-8.2", {"is_publicly_accessible": False, "is_mtls_connection_required": False})


def test_sc_8_3():
    def lb(protocols, suite="oci-modern-ssl-cipher-suite-v1"):
        ssl = NS(protocols=protocols, cipher_suite_name=suite)
        data = NS(listeners={"https": NS(ssl_configuration=ssl), "http": NS(ssl_configuration=None)}, backend_sets={})
        return Ctx({oci.load_balancer.LoadBalancerClient: NS(get_load_balancer=lambda i: resp(data))})
    assert run("SC-8.3", {}, lb(["TLSv1.1", "TLSv1.2"]))
    assert run("SC-8.3", {}, lb(["TLSv1.2"], "oci-wider-compatible-ssl-cipher-suite-v1"))
    assert not run("SC-8.3", {}, lb(["TLSv1.2", "TLSv1.3"]))


# ---------------------------------------------------------------- SC-12, SC-28, CP
def test_sc_12_and_28():
    assert run("SC-12.1", {"protection_mode": "SOFTWARE"}) and not run("SC-12.1", {"protection_mode": "HSM"})
    assert run("SC-28.1", {"kms_key_id": None}) and not run("SC-28.1", {"kms_key_id": "k"})
    assert not run("SC-28.1", {"kms_key_id": None, "is_free_tier": True})
    assert run("SC-28.2", {"kms_key_id": None}) and not run("SC-28.2", {"kms_key_id": "k"})


def test_cp_9():
    assert run("CP-9.1", {"is_attached": True, "has_backup_policy": False})
    assert not run("CP-9.1", {"is_attached": True, "has_backup_policy": None})
    assert not run("CP-9.1", {"is_attached": False, "has_backup_policy": False})
    assert run("CP-9.2", {"is_attached": True, "has_backup_policy": False})
    assert not run("CP-9.2", {"is_attached": True, "has_backup_policy": True})


def test_cp_9_3():
    dbs = [NS(id="d1", db_name="ORCL", lifecycle_state="AVAILABLE", db_backup_config=NS(auto_backup_enabled=False)),
           NS(id="d2", db_name="OK", lifecycle_state="AVAILABLE", db_backup_config=NS(auto_backup_enabled=True))]
    def databases(*, compartment_id, db_home_id):
        assert db_home_id == "home"
        return resp(dbs)
    homes = [NS(id="home", lifecycle_state="AVAILABLE"), NS(id="gone", lifecycle_state="TERMINATED")]
    ctx = Ctx({oci.database.DatabaseClient: NS(list_db_homes=lambda **k: resp(homes), list_databases=databases)})
    assert [v.check for v in run("CP-9.3", {}, ctx)] == ["d1"]


def test_cp_6_1_and_10_1():
    assert run("CP-6.1", {"name": "db-backup", "replication_enabled": False})
    assert not run("CP-6.1", {"name": "db-backup", "replication_enabled": True})
    assert not run("CP-6.1", {"name": "web", "replication_enabled": False})
    prod = {"freeform_tags": {"environment": "PROD"}, "is_data_guard_enabled": False}
    assert run("CP-10.1", prod)
    assert not run("CP-10.1", {**prod, "is_data_guard_enabled": True})
    assert not run("CP-10.1", {"defined_tags": {"Ops": {"Environment": "dev"}}, "is_data_guard_enabled": False})


def test_every_rule_has_a_test():
    """Keep last: every catalog entry was exercised above."""
    assert set(CATALOG) - TESTED == set()


def test_retry_evidence_requires_same_key_run_and_time():
    from guard.viewer import finding_evidence

    source = "findings/dt=2026-12-09/run=r1/region=test/type=oke_cluster/shard=0-retry-1.jsonl"
    key = "NIST-SI-7.1|cluster"
    at = "2026-12-09T04:36:59.468+00:00"
    record = {"key": key, "rule_id": "NIST-SI-7.1", "run_id": "r1", "checked_at": at,
              "resource": {"name": "cluster"}, "details": {"image_policy_config": None}}
    store = {source.replace("-retry-1", ""): json.dumps(record).encode()}
    evidence = finding_evidence(store, source, key, False, checked_at=at)
    assert evidence["configuration"] == {"name": "cluster"}
    assert evidence["observed"] == {"image_policy_config": None}
    assert finding_evidence(store, source, key, False, checked_at="another observation") is None
    assert finding_evidence(store, source, "another finding", False, checked_at=at) is None
    record["run_id"] = "other"
    store[source.replace("-retry-1", "")] = json.dumps(record).encode()
    assert finding_evidence(store, source, key, False, checked_at=at) is None
