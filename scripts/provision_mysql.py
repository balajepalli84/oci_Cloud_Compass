"""Create per-function Vault credentials and grant only the Compass tables used by that role."""
import base64, json, os, secrets, sys, time
from pathlib import Path
import oci
import pymysql
from guard.db.mysql import tls_context, physical

c = sys.argv[1]
mysql_host = os.environ["COMPASS_MYSQL_HOST"]
cfg = oci.config.from_file(profile_name="compass")
signer = oci.auth.signers.SecurityTokenSigner(Path(cfg["security_token_file"]).expanduser().read_text().strip(),
    oci.signer.load_private_key_from_file(os.path.expanduser(cfg["key_file"])))
v = oci.vault.VaultsClient(cfg, signer=signer)
f = oci.functions.FunctionsManagementClient(cfg, signer=signer)
iam = oci.identity.IdentityClient(cfg, signer=signer)
app = next(x for x in f.list_applications(c).data if x.display_name=="compass-v2-app")
roles = {x.display_name:x.id for x in f.list_functions(app.id).data}
existing = {x.secret_name:x for x in oci.pagination.list_call_get_all_results(v.list_secrets,c).data}
ref = existing["compass-v2-admin-client-secret"]
grants = json.loads(Path("reports/mysql-grants.json").read_text())
for role in ("worker", "viewer", "orchestrator"):
    grants[role]["compass_v3_tenant.doc"] = 1
    for family in ("findings", "activity", "history"):
        grants[role]["compass_v2_"+family] = 1 if role=="viewer" else 2
for role in ("admin","viewer"):
    grants[role]["compass_page_profiles"] = 1
conn = pymysql.connect(host="127.0.0.1",port=13306,user="compassadmin",password=input().strip(),
                       ssl=tls_context(),autocommit=True)
cur = conn.cursor()
ids = {}
statements = []
for role, tables in grants.items():
    user = "cc_"+role.replace("compass-v2-","").replace("-","_")
    name = "compass-mysql-"+role
    if name not in existing:
        password = "Aa9!"+secrets.token_hex(14)
        payload = json.dumps(dict(host=mysql_host,user=user,password=password)).encode()
        model = oci.vault.models
        secret = v.create_secret(model.CreateSecretDetails(compartment_id=c,secret_name=name,
            vault_id=ref.vault_id,key_id=ref.key_id,secret_content=model.Base64SecretContentDetails(
                content=base64.b64encode(payload).decode(),stage="CURRENT"))).data
    else:
        secret = existing[name]
        bundle = oci.secrets.SecretsClient(cfg,signer=signer).get_secret_bundle(secret.id).data
        password = json.loads(base64.b64decode(bundle.secret_bundle_content.content))["password"]
    ids[role]=secret.id
    cur.execute("CREATE USER IF NOT EXISTS %s@'%%' IDENTIFIED BY %s REQUIRE SSL",(user,password))
    for table,level in tables.items():
        rights = "SELECT,INSERT,UPDATE" if level==2 else "SELECT"
        cur.execute(f"GRANT {rights} ON compass.{physical(table)} TO %s@'%%'",(user,))
    with pymysql.connect(host="127.0.0.1",port=13306,user=user,password=password,ssl=tls_context()) as check:
        check.cursor().execute("SELECT 1")
    statements.append(f"Allow any-user to read secret-bundles in compartment id {c} where all "
                      f"{{request.principal.type='fnfunc',request.principal.id='{roles[role]}',target.secret.id='{secret.id}'}}")
    print(role,"verified",len(tables),flush=True)
Path("reports/mysql-secrets-ids.json").write_text(json.dumps(ids,indent=2))
iam.create_policy(oci.identity.models.CreatePolicyDetails(compartment_id=c,name="compass-mysql-runtime",
    description="One MySQL credential per Compass function",statements=statements))
