import json
from pathlib import Path
from guard.db import schema
from guard.db.page_stores import PageStores


def test_page_delivery_survives_interruption(db,repos,monkeypatch):
    prefix=db.prefix+"pages"
    spec=json.loads((Path(schema.__file__).with_name("spokes.json")).read_text())
    db.execute_ddl(spec["activity"]["ddl"].replace("{p}",prefix))
    pages=PageStores(db,prefix)
    db.pages=pages
    original=pages.deliver
    try:
        def offline(receipt):
            raise RuntimeError("destination unavailable")
        monkeypatch.setattr(pages,"deliver",offline)
        record={"event_id":"sample","event_time":"2026-12-05T00:00:00Z","resource":{"id":"sample-resource"}}
        assert repos.activity.add("tspok001",record,service="Compute")
        assert not db.query("SELECT * FROM "+prefix+"_activity")
        monkeypatch.setattr(pages,"deliver",original)
        pages.drain("tspok001")
        rows=db.query("SELECT * FROM "+prefix+"_activity")
        assert len(rows)==1 and rows[0]["record"]["event_id"]=="sample"
        assert not db.query(f"SELECT * FROM {pages.queue} WHERE service = '_compass_page_delivery'")
    finally:
        db.pages=None
        db.execute_ddl("DROP TABLE "+prefix+"_activity")


def test_finding_page_is_filled_after_excluding_access_inventory(repos):
    from guard.v3_reader import V3FindingStore
    from tests.v3.test_v3_store import NOW,bucket,finding,record
    tid = "tspok002"
    for i,rule in enumerate(("CIS-1.1","CIS-1.2","CIS-1.3","HRA-1.1","HRA-1.2")):
        resource = bucket(900+i)
        record(repos,tid,resource,finding(resource,rule=rule),at=NOW+i)
    reader=V3FindingStore(None,repos,tid)
    rows,cursor=reader.current_findings_page("2026-12-04","",2)
    rest,_=reader.current_findings_page("2026-12-04",cursor,2)
    assert len(rows)==2 and len(rest)==1
    assert {r["metadata"]["rule_id"] for r in rows+rest}=={"CIS-1.1","CIS-1.2","CIS-1.3"}

    linked,more=reader.resource_findings(resource_id=bucket(900)["id"])
    assert [row["metadata"]["rule_id"] for row in linked]==["CIS-1.1"] and more is None
