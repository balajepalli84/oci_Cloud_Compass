"""Public identifiers and documentation for the Privileged Access checks."""

LEGACY_IDS = {"PA-1.1": "HRA-1.1", "PA-1.2": "HRA-1.2"}
CURRENT_IDS = {old: new for new, old in LEGACY_IDS.items()}

# OCI also marks sign-in, self-service and viewer roles as adminRole.
# Match a domain's role ID against this narrower set of administrative roles.
DOMAIN_ADMIN = "Identity Domain Administrator"
ELEVATED_APP_ROLES = frozenset({
    DOMAIN_ADMIN, "Security Administrator", "User Administrator", "User Manager",
    "Application Administrator", "Named Application Administrator", "Help Desk Administrator",
    "Approval Workflow Administrator", "Kerberos Administrator", "DB Administrator",
    "Digitalid Admin", "ServiceAdministrator", "AG_Administrator",
})

CATALOG = [
    ("PA-1.1", "Identity domain administrators", "Daily configuration scan", "Identity domain administrators and confidential applications with elevated administrative roles.", "Resolves Identity Domain Administrator memberships and matches application grants to recognized administrative role IDs in each domain.", "identities"),
    ("PA-1.2", "Tenancy administrators and privileged policies", "Daily configuration scan", "Administrators, tenancy-wide resource and policy managers, cross-tenancy policies and approved limit increases.", "Matches IAM statements with identity-domain groups and their users. Also reads successful service limit increases from the last 90 days.", "identities"),
    ("PA-1.3", "Cross-tenancy policy changes", "OCI Audit delivery", "Successful create, update and delete operations affecting cross-tenancy policy statements.", "Compares previous and current policy statements for Admit or Endorse grants.", "audit"),
    ("PA-1.4", "KMS key and access changes", "OCI Audit delivery", "Disabled keys and changes to IAM policy statements granting key or vault access.", "Matches successful DisableKey operations and compares changed IAM statements for KMS permissions.", "audit"),
    ("PA-1.5", "Quota and service limit changes", "OCI Audit delivery", "Quota increases, removed quota restrictions and service limit increase requests.", "Compares previous and current quota statements and matches successful limit request events.", "audit"),
    ("PA-1.6", "Confidential application secret age", "Daily inventory and OCI Audit delivery", "Privileged confidential applications with a missing rotation date or a confirmed rotation at least 90 days old.", "Matches successful secret-regeneration events to application IDs. The portal evaluates age from the saved Audit timestamp.", "rotation"),
    ("PA-1.7", "Unusual service spending", "FinOps cache refresh", "OCI services whose daily USD cost increased by more than $50 within a tenancy.", "Compares OCI FOCUS effective costs across UTC billing days and lists changes by compartment and region in Anomaly Activity.", "cost"),
]

PRIORITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
PRIORITY_KEY = "privileged-access-priorities.json"
DEFAULT_PRIORITIES = dict(zip((row[0] for row in CATALOG),
                              ("HIGH", "HIGH", "HIGH", "HIGH", "MEDIUM", "MEDIUM", "MEDIUM")))


def priorities(store):
    return {**DEFAULT_PRIORITIES, **(store.get_json(PRIORITY_KEY) or {})}


def public_id(rule_id):
    return CURRENT_IDS.get(rule_id, rule_id)


def normalize(doc):
    return {**doc, "rules": [{**rule, "id": public_id(rule["id"])}
                             if isinstance(rule, dict) and rule.get("id") in CURRENT_IDS else rule
                             for rule in doc["rules"]]} if isinstance(doc.get("rules"), list) else doc


def check_details(svc, check):
    import inspect
    import os
    from datetime import datetime, timedelta, timezone
    from pathlib import Path
    from . import high_risk_items as risk
    from . import privileged_access as pa

    rule_id, _, _, _, _, source = check
    if source == "identities":
        active = (svc.store.get_json(pa.inventory_key(rule_id)) or {})
        items = [p for p in active.get("profiles", []) if pa.has_privileged_profile(p)]
        checked_at = active.get("published")
        functions = []
    elif source == "audit":
        terms = {"PA-1.3": ("Cross-tenancy policy changed",), "PA-1.4": ("KMS access policy changed","KMS key disabled"),
                 "PA-1.5": ("Service limit increase requested","Quota increased","Quota restriction removed; review effective limit")}
        items = [p for p in risk.event_items(svc).values() if any(g["access"] in terms[rule_id] for g in p["grants"])]
        checked_at = None
        functions = [risk.audit_reasons, risk.capture, risk.limits]
    elif source == "rotation":
        from .changes import parse_ts
        apps = [p for p in pa.profiles(svc.store).values() if p["kind"] == "Confidential application"]
        pa.attach_secret_dates(svc.store, apps)
        cutoff = datetime.now(timezone.utc) - timedelta(days=90)
        items = [p for p in apps if not p.get("secret_rotation") or parse_ts(p["secret_rotation"]["rotated_at"]) <= cutoff]
        checked_at = None
        functions = [pa.record_secret_rotation, pa.attach_secret_dates]
    else:
        from compass_finops.func import service_cost_anomalies
        from compass_finops.finops import service_anomalies, service_spend
        data = service_cost_anomalies() if os.environ.get("FINOPS_WEB_BUCKET") else {}
        items = [dict(p, name=f"{p['service']} · {p['tenancy']}", kind="Service cost anomaly") for p in data.get("items", [])]
        checked_at = None
        functions = [service_spend, service_anomalies]
    code = [{"name": fn.__name__, "text": inspect.getsource(fn)} for fn in functions]
    if source == "identities":
        paths = ["builtin_plugins/high_risk_identities.py"]
        if rule_id == "PA-1.2":
            paths.append("builtin_plugins_policy.py")
        folder = Path(__file__).parent
        code = [{"name": name, "text": (folder / name).read_text(encoding="utf-8")} for name in paths]
    rows = [{k: p.get(k) for k in ("id","name","kind","region")} for p in sorted(items, key=lambda p: p["name"].casefold())[:50]]
    return {"total": len(items), "items": rows, "checked_at": checked_at,
            "code": code}
