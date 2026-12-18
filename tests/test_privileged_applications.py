import json
from types import SimpleNamespace as Item

from guard import privileged_access as pa
from guard import plugins
from guard.plugin_api import SCAN_CHECKS
from guard.pa_catalog import DOMAIN_ADMIN


def test_domain_admin_uses_verified_role_ids():
    domain = Item(id="d", display_name="Domain", home_region="region", compartment_id="c")
    roles = [
        Item(id="domain", display_name=DOMAIN_ADMIN, admin_role=True),
        Item(id="users", display_name="User Administrator", admin_role=True),
        Item(id="signin", display_name="Signin", admin_role=True),
        Item(id="viewer", display_name="User Viewer", admin_role=True),
        Item(id="custom", display_name="Application Administrator", admin_role=False),
    ]

    def app(name, *ids):
        return Item(id=name, ocid=name, client_type="confidential", meta=None,
                    granted_app_roles=[Item(value=i, display=DOMAIN_ADMIN, app_name="app") for i in ids])

    apps = [app("ordinary", "signin", "viewer", "custom"), app("no-roles"),
            app("delegated", "signin", "users"), app("direct", "domain")]

    def page(items):
        return Item(data=Item(resources=items, total_results=len(items)))

    def members(role, **kwargs):
        assert role == "domain"
        return Item(data=Item(members=[Item(type="App", value="direct"), Item(type="App", value="member")]))

    client = Item(list_app_roles=lambda **kw: page(roles), list_apps=lambda **kw: page(apps),
                  get_app_role=members, get_app=lambda i, **kw: Item(data=app(i)))
    domain.home_region_url = "https://example.invalid"
    client.list_domains = lambda *a, **kw: [domain]
    ctx = Item(client=lambda *a, **kw: client, home_region="region", compartment_ids=["c"],
               list_all=lambda fn, *a, **kw: fn(*a, **kw), time_remaining=lambda: 30)
    plugins.load_all()
    findings = list(SCAN_CHECKS["risk_domain_admin"].fn(ctx))
    assert [(f.resource_id, f.details["access"]) for f in findings] == [
        ("delegated", "User Administrator"), ("direct", DOMAIN_ADMIN), ("member", DOMAIN_ADMIN)]
    assert findings[0].details["role_id"] == "users"


def test_legacy_and_published_inventory_require_elevated_grants():
    app = "Confidential application"
    ordinary = dict(id="client", kind=app, application_roles=[{"role": "Signin"}],
                    grants=[{"source": "client-secret-review", "access": "Client secret rotation review"},
                            {"source": "viewer", "role_id": "viewer", "access": "User Viewer"}])
    admin = dict(id="admin", kind=app, grants=[{"source": "role", "access": DOMAIN_ADMIN}])
    data = {pa.inventory_key("PA-1.1"): {"profiles": [ordinary, admin]}}
    store = Item(get_json=data.get)
    assert list(pa.profiles(store)) == ["admin"]
    for kind in ("User", "Group", "Policy", "Service limit increase"):
        assert pa.has_privileged_profile({"kind": kind})

    data.clear()
    store.get_with_etag = lambda key: (None, None)
    store.put_new = lambda key, body: bool(data.setdefault(key, json.loads(body)))
    findings = [dict(resource_id=p["id"], resource_name=p["id"],
                     details=dict(g, principal_type=app, application_roles=p.get("application_roles", [])))
                for p in [ordinary, admin] for g in p["grants"]]
    pa.publish_profiles(store, "PA-1.1", "run", findings)
    assert [p["id"] for p in data[pa.inventory_key("PA-1.1")]["profiles"]] == ["admin"]
