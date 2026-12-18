"""Run against candidate function archives using isolated source IDs and a pinned tunnel."""
import os, sys, uuid
from pathlib import Path
role = sys.argv[1]
import zipfile
base = Path("reports/mysql-checkpoint/candidate")
with zipfile.ZipFile(base/(role+".zip")) as z:
    for item in z.namelist():
        if item.startswith("function/guard/") and item.endswith((".py",".json",".pem")):
            z.extract(item,base/role)
sys.path.insert(0,str(base/role/"function"))
os.environ.update(COMPASS_DATABASE="mysql", COMPASS_DB_SOURCE="compass-iad")
import pymysql
if "--local" in sys.argv:
    import guard.db
    guard.db.__path__.insert(0, str(Path(__file__).resolve().parents[1]/"function/guard/db"))
from guard.db import connect, repos
from guard.db.client import Put
from guard.db.mysql import MySQL, tls_context, SCHEMA, physical
from guard.db.mysql_rows import Rows
from types import SimpleNamespace

conn = pymysql.connect(host="127.0.0.1",port=13306,user="compassadmin",password=input().strip(),
                       database="compass",autocommit=True,ssl=tls_context())
db = connect("compass_v3",region="us-ashburn-1",compartment="test")
assert isinstance(db, MySQL)
db.session = lambda: conn
tid="t0000001"
if role in ("viewer","admin","worker","orchestrator","event"):
    repo=repos(db)
    first, cursor=repo.findings.list(tid, limit=5)
    assert len(first)==5 and cursor
    second, _=repo.findings.list(tid,cursor=cursor,limit=5)
    assert not {r["fkey"] for r in first}.intersection(r["fkey"] for r in second)
    assert repo.findings.list(tid,facets=[first[0]["facets"][0]],limit=5)[0]
    assert repo.findings.list(tid,rule=first[0]["rule_id"],limit=5)[0]
    assert db.query("SELECT t.summary.resource_name AS resource_name FROM compass_page_findings t WHERE t.tid=$tid AND contains(lower(t.summary.resource_name), $q) LIMIT 2",dict(tid=tid,q=""))
    assert not db.query("SELECT * FROM compass_page_findings t WHERE t.tid=$tid",dict(tid="x' OR 1=1 --"))
    assert db.query("SELECT * FROM compass_v3_resource.event t WHERE t.tid=$tid LIMIT 1",dict(tid=tid))
    print(role,"paging, facets, search, isolation passed",flush=True)

db.source="integration-"+uuid.uuid4().hex
for name in ("compass_v3_resource_finding","compass_page_findings","compass_v2_findings","compass_fleet_runs"):
    with conn.cursor() as tmp:
        tmp.execute("SHOW CREATE TABLE "+name)
        tmp.execute(tmp.fetchone()[1].replace("CREATE TABLE ", "CREATE TEMPORARY TABLE ", 1))
table="compass_v3_resource.finding"
key=dict(tid=tid,rkey="test",fid="test")
row=dict(key,status="OPEN",summary={"ok":True},facets=["shared"])
try:
    if role in ("worker","event"):
        from guard.db.page_stores import PageStores
        db.pages=PageStores(db,"compass_page")
        assert db.write([Put(table,row,if_absent=True)])
        assert db.get("compass_page_findings",key)[0]["summary"]==row["summary"]
        _, ver=db.get(table,key)
        assert db.write([Put(table,dict(row,status="CLOSED"),match_version=ver)])
        assert not db.write([Put(table,row,match_version=ver)])
        assert not db.write([Put(table,row),Put(table,row,if_absent=True)])
        assert db.get(table,key)[0]["status"]=="CLOSED"
        assert db.get("compass_page_findings",key)[0]["status"]=="CLOSED"
    legacy=Rows(db)
    doc=dict(docid="test",segment=0,name="abc/1",content="test",kind="object")
    req=SimpleNamespace(option="IF_ABSENT",value=doc,ttl=1)
    assert legacy.update_row("compass_v2_findings",req).status==200
    assert legacy.update_row("compass_v2_findings",req).status==412
    cur=conn.cursor()
    cur.execute("UPDATE compass_v2_findings SET write_version=NULL WHERE source_id=%s",(db.source,))
    original, version=db.get("compass_v2_findings",dict(docid="test",segment=0))
    assert version==bytes(16)
    assert db.write([Put("compass_v2_findings",original,match_version=version)])
    assert not db.write([Put("compass_v2_findings",original,match_version=version)])
    _, current=db.get("compass_v2_findings",dict(docid="test",segment=0))
    assert legacy.get_row("compass_v2_findings",["docid:test","segment:0"]).data.value["content"]=="test"
    query=SimpleNamespace(statement="DECLARE $p STRING; SELECT name FROM compass_v2_findings t WHERE starts_with(name, $p)",variables={"$p":"abc/"})
    assert legacy.query(query).data.items==[dict(name="abc/1")]
    cur=conn.cursor()
    cur.execute("UPDATE compass_v2_findings SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 SECOND WHERE source_id=%s",(db.source,))
    assert not legacy.query(query).data.items
    assert not db.write([Put("compass_v2_findings",original,match_version=current)])
    assert legacy.update_row("compass_v2_findings",req).status==200
    assert db.write([Put("compass_fleet_runs",dict(sid="x",run="1",report=dict(state="ok")))])
    assert db.query("SELECT t.report.state AS state FROM compass_fleet_runs t WHERE t.sid=$sid",{"sid":"x"})==[dict(state="ok")]
    print(role,"transaction and legacy checks passed",flush=True)
finally:
    conn.close()
