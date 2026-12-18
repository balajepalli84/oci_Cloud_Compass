"""Check each runtime's TLS identity and table grants without printing credentials or records."""
from pathlib import Path
import base64, json, os
import oci, pymysql
from guard.db.mysql import MySQL, physical, tls_context
from guard.db import repos

cfg=oci.config.from_file(profile_name="compass")
signer=oci.auth.signers.SecurityTokenSigner(Path(cfg['security_token_file']).expanduser().read_text().strip(),
    oci.signer.load_private_key_from_file(os.path.expanduser(cfg['key_file'])))
vault=oci.secrets.SecretsClient(cfg,signer=signer)
grants=json.loads(Path('reports/mysql-grants.json').read_text())
for role,secret_id in json.loads(Path('reports/mysql-secrets-ids.json').read_text()).items():
    data=vault.get_secret_bundle(secret_id).data
    cred=json.loads(base64.b64decode(data.secret_bundle_content.content))
    with pymysql.connect(host="127.0.0.1",port=13306,user=cred["user"],password=cred["password"],
                         database="compass",ssl=tls_context(),autocommit=True) as conn:
        db=MySQL("compass_v3",lambda:conn,"compass-iad")
        cur=conn.cursor()
        for table,level in grants[role].items():
            cur.execute("SELECT 1 FROM "+physical(table)+" LIMIT 1")
            if level==2:
                cur.execute("UPDATE "+physical(table)+" SET write_version=write_version WHERE FALSE")
        if not role.startswith("compass-"):
            config, version=db.get("compass_v3_tenant.doc",dict(tid="t0000001",name="rules.json",rev=0))
            assert config and version
            assert repos(db).findings.list("t0000001",limit=3)[0]
            assert db.query("SELECT * FROM compass_v2_findings t WHERE t.kind='object' LIMIT 1")
        if role=="viewer":
            try: cur.execute("UPDATE compass_v3_resource SET write_version=write_version WHERE FALSE")
            except pymysql.Error as e: assert e.args[0]==1142
            else: raise AssertionError("Unexpected viewer write access")
        print(role,"OK",flush=True)
