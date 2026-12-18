"""Exercise the deployed worker and viewer contracts with a disposable source namespace."""
from datetime import datetime, timezone
import os, sys, uuid
from pathlib import Path
role=sys.argv[1]
sys.path.insert(0,str(Path("reports/mysql-checkpoint/candidate")/role/"function"))
from guard.db import repos
from guard.db.mysql import MySQL, tls_context, physical
from guard.db.page_stores import PageStores
from guard.v3_reader import V3FindingStore
from guard.db.config_store import ConfigStore
from guard.nosql_store import NoSqlStore
from guard.db.mysql_rows import Rows
import pymysql
from types import SimpleNamespace
conn=pymysql.connect(host="127.0.0.1",port=13306,user="compassadmin",password=input().strip(),
                     ssl=tls_context(),database="compass",autocommit=True)
db=MySQL("compass_v3",lambda:conn,"compass-iad")
db.pages=PageStores(db,"compass_page")
tid="t0000001"
repo=repos(db)
if role=="viewer":
    for r in [repo.findings,repo.activity,repo.changes]:
        r.table=db.pages.tables[r.table][0]
    store=V3FindingStore(None,repo,tid)
    day=store.latest_finding_day("2026-12-01","2026-12-19")
    print("Latest day",day,flush=True)
    rows,page=store.current_findings_page(day,None,10)
    assert len(rows)==10 and page
    assert store.current_findings_page(day,page,10)[0]
    assert store.search_current_findings("2026-12-01",day,"root",[("oci",[],[])],None,5)[0]
    print("Overview open",len(store.open_overview_rows(day)),flush=True)
    for r in (repo.activity,repo.changes):
        rows,page=r.list(tid,limit=5)
        assert len(rows)==5 and page
        assert r.list(tid,cursor=page,limit=5)[0]
    print("Dashboard, search, activity and changes passed")
    sys.exit()
db.source="integration-"+uuid.uuid4().hex
try:
    now=datetime.now(timezone.utc).isoformat()
    event={"event_id":"mysql-test","event_time":now,"operation":"verify","resource":{"id":"test"}}
    assert repo.activity.add(tid,event,service="test")
    assert not repo.activity.add(tid,event,service="test")
    assert len(db.query("SELECT * FROM compass_page_activity t WHERE t.tid=$tid",dict(tid=tid)))==1
    config=ConfigStore(db,tid)
    assert config.put_new("test.json",b'{"test":true}')
    raw,etag=config.get_with_etag("test.json")
    assert config.put_if_match("test.json",b'{"test":false}',etag)
    assert not config.put_if_match("test.json",raw,etag)
    legacy=NoSqlStore(SimpleNamespace(default_region="us-ashburn-1"),"compass_v2_findings",compartment_id="test")
    legacy._client=lambda region=None:Rows(db)
    body=os.urandom(640000)
    assert legacy.put_new("test/large",body)
    assert legacy.get_with_etag("test/large")[0]==body
    assert "test/large" in list(legacy.list("test/"))
    print("Idempotent event, atomic page, versioned config and large object passed")
finally:
    for table in ("compass_v3_resource","compass_v3_resource.event","compass_page_activity","compass_v3_tenant.doc","compass_v2_findings"):
        conn.cursor().execute("DELETE FROM "+physical(table)+" WHERE source_id=%s",(db.source,))
    conn.close()
