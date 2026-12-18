"""Build additive patches for role-specific live archives, preserving other deployed code."""
from pathlib import Path
import hashlib
import json
import zipfile

ROOT = Path(__file__).resolve().parents[1]
ARCHIVES = ROOT.parent / "reports/mysql-checkpoint"
DRIVER = ROOT.parent / ".tools/mysql312/pymysql"
FILES = ("mysql.py", "mysql_rows.py", "mysql_schema.json", "mysql_endpoint.pem", "backend.py",
         "mysql_connection.py", "mysql_sql.py", "mysql_transactions.py")


def patch(name, text):
    if "import selected_mysql" in text:
        return text
    old, extra = {
        "db/client.py": ('    endpoint = endpoint or os.environ.get("COMPASS_NOSQL_ENDPOINT")',
                         '    from .backend import selected_mysql\n    if selected_mysql():\n        from .mysql import MySQL\n        return MySQL(prefix)\n'),
        "nosql_store.py": ('        return self.ctx.client(oci.nosql.NosqlClient, region,',
                           '        from .db.backend import selected_mysql\n        if selected_mysql():\n            from .db.mysql_rows import Rows\n            return Rows()\n'),
        "fleet_master.py": ('        self.client = ctx.client(oci.nosql.NosqlClient)',
                            '        from .db.backend import selected_mysql\n        if selected_mysql():\n            from .db.mysql_rows import Rows\n            self.client = Rows()\n        else:\n    '),
    }[name]
    if text.count(old) != 1:
        raise ValueError(name)
    return text.replace(old, extra + old)


def build(role):
    path = ARCHIVES / (role + ".zip")
    manifest = json.loads(path.with_suffix(".json").read_text())
    assert hashlib.sha256(path.read_bytes()).hexdigest() == manifest["sha256"]
    overrides = {"function/guard/db/"+n: (ROOT/"function/guard/db"/n).read_bytes() for n in FILES}
    assert (DRIVER/"__init__.py").exists()
    for p in DRIVER.rglob("*.py"):
        overrides["python/"+p.relative_to(DRIVER.parent).as_posix()] = p.read_bytes()
    with zipfile.ZipFile(path) as z:
        for name in ("db/client.py", "nosql_store.py", "fleet_master.py"):
            key = "function/guard/"+name
            if key in z.namelist():
                overrides[key] = patch(name, z.read(key).decode()).encode()
        dest = ARCHIVES/"candidate"
        dest.mkdir(exist_ok=True)
        with zipfile.ZipFile(dest/path.name, "w", zipfile.ZIP_DEFLATED, compresslevel=2) as out:
            for item in z.infolist():
                if item.filename not in overrides:
                    out.writestr(item,z.read(item))
            for key,data in overrides.items():
                out.writestr(key,data)
                if key.startswith("function/"):
                    target = dest/role/key
                    target.parent.mkdir(parents=True,exist_ok=True)
                    target.write_bytes(data)
    print(role, "built",flush=True)


if __name__=="__main__":
    import sys
    if "--local" in sys.argv:
        for name in ("db/client.py", "nosql_store.py", "fleet_master.py"):
            p=ROOT/"function/guard"/name
            p.write_text(patch(name,p.read_text(encoding="utf8")),encoding="utf8")
    else:
        for path in ARCHIVES.glob("*.zip"):
            build(path.stem)
