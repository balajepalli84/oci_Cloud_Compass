from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import pytest

from guard import fleet, fleet_master as master
from guard.store import MemoryStore

TENANT = "ocid1.tenancy.oc1.." + "a"*60
DAY = fleet.now().strftime("%Y%m%d")
RUN = DAY+"T010000Z-ab12"


class Tables:
    keys = {"registry":("publisher",), "runs":("source","run"), "daily":("source","cycle")}
    def __init__(self):
        self.data = {}
    def get(self, table, **key):
        return self.data.get((table,tuple(key[k] for k in self.keys[table])), ({},None))
    def save(self, table, row, tag=None):
        key = (table,tuple(row[k] for k in self.keys[table]))
        _, old = self.data.get(key,({},None))
        if old!=tag:
            return False
        self.data[key] = row,(old or 0)+1
        return True
    def rows(self, table, cycle=None):
        return [row for (name,_),(row,_) in self.data.items() if name==table and (not cycle or row["cycle"]==cycle)]


def report(run=RUN):
    return {"schema":1,"tenancy":TENANT,"run":run,"cycle":fleet.cycle_for(run),"state":"Complete",
            "planned":1,"completed":1,"rules":[{"id":"A","severity":"HIGH","version":"a"*16,"open":3,"new":1,
                                                "suppressed":2,"resolved":0}]}


def test_ingestion_replay_order_enrollment_and_privacy():
    db = Tables()
    db.save("registry", {"publisher":"pub","source":TENANT,"info":{"enabled":True,"name":"Example","start":"2020-01-01"}})
    incoming = report()
    with pytest.raises(PermissionError):
        master.accept(db,"foreign",incoming)
    with pytest.raises(PermissionError):
        master.accept(db,"pub",{**incoming,"tenancy":TENANT+"b"})
    with pytest.raises(ValueError):
        master.accept(db,"pub",{**incoming,"raw_evidence":"private"})
    ok = master.accept(db,"pub",incoming)
    assert ok == master.accept(db,"pub",incoming)
    with pytest.raises(master.Conflict):
        master.accept(db,"pub",{**incoming,"rules":[]})
    later = {**report(DAY+"T020000Z-ab12"),"state":"Partial","rules":[]}
    master.accept(db,"pub",later)
    master.accept(db,"pub",incoming)
    _, view = master.serve(db,"fleet-overview",{"cycle":incoming["cycle"]})
    row, = view["tenancies"]
    assert row["state"]=="Partial" and row["complete"]["counts"]["HIGH"]==3
    assert master.serve(db,"fleet-rules",{"cycle":incoming["cycle"]})[1]["items"][0]["rules"]==incoming["rules"]


def test_coverage_and_immutable_capture():
    st = MemoryStore("local")
    job = {"region":"home","resource_type":"bucket","shard":0,"run_id":RUN}
    job2 = {**job,"shard":1}
    started = datetime.strptime(RUN[:16],"%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    st.put_json(f"runs/{RUN}/manifest.json",{"plan":[job,job2],"started_at":started.isoformat()})
    st.put_json(f"runs/{RUN}/config.json",{"rules":[{"id":"A","severity":"HIGH"}]})
    st.put_json(f"runs/{RUN}/fleet-manual.json",{"hidden":{"state":"SUPPRESSED"}})
    obs = [{"key":k,"rule_id":"A","status":"NEW"} for k in ("key","hidden")]
    summary = {"rules":{"A":{}},"errors_total":0,"completed_at":started.isoformat()}
    fleet.capture(st,job,summary,obs,{"key"})
    assert fleet.assemble(st,RUN,TENANT,started) is None
    partial = fleet.assemble(st,RUN,TENANT,started+timedelta(hours=13))
    assert partial["state"]=="Partial" and partial["rules"]==[]
    fleet.capture(st,job2,summary,obs,{"key"})
    complete = fleet.assemble(st,RUN,TENANT,started)
    fleet.validate(complete)
    rule, = complete["rules"]
    assert (rule["open"],rule["new"],rule["suppressed"])==(1,1,1)
    assert "hidden" not in fleet.encode(complete)
    assert len(fleet.encode(complete))<1000


def test_admin_reads_require_verified_role(monkeypatch):
    from guard.admin import serve
    monkeypatch.setenv("FLEET_PREFIX","compass_fleet")
    for route in ("fleet-run","fleet-overview","fleet-rules","fleet-history"):
        result = serve(SimpleNamespace(),"GET","/admin/api/admin/"+route,{"x-compass-role":"viewer"})
        assert result[0]==403


def test_delivery_retries_sealed_content(monkeypatch):
    from guard import fleet_delivery as delivery
    store = MemoryStore("outbox")
    root = "fleet-outbox/"+fleet.cycle_for(RUN)+"/"+RUN
    store.put_json(root+"/pending",{})
    store.put_json(root+"/sealed",report())
    svc = SimpleNamespace(store=store,ctx=SimpleNamespace(tenancy_id=TENANT))
    monkeypatch.delenv("FLEET_PREFIX",raising=False)
    def unavailable(*args):
        raise ConnectionError()
    monkeypatch.setattr(delivery,"publish_remote",unavailable)
    with pytest.raises(RuntimeError):
        delivery.drain(svc)
    assert store.get_json(root+"/ack") is None
    monkeypatch.setattr(delivery,"publish_remote",lambda ctx,r: {"status":"published","digest":fleet.digest(r)})
    assert delivery.drain(svc)=={"published":1}
    assert delivery.drain(svc)=={"published":0}


def test_publisher_requires_own_signed_token(monkeypatch):
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa
    from guard import fleet_delivery as delivery, http_identity
    keys=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    provider=SimpleNamespace(get_signing_key_from_jwt=lambda _:SimpleNamespace(key=keys.public_key()))
    monkeypatch.setattr(http_identity,"_provider",lambda domain:("issuer",provider))
    for name,value in {"FLEET_DOMAIN":"https://issuer.example","FLEET_AUDIENCE":"fleet","FLEET_SCOPE":"publish"}.items():
        monkeypatch.setenv(name,value)
    db=Tables()
    db.save("registry",{"publisher":"pub","source":TENANT,"info":{"enabled":True}})
    monkeypatch.setattr(delivery,"FleetStore",lambda _:db)
    def submit(**overrides):
        claims={"exp":fleet.now()+timedelta(minutes=5),"iat":fleet.now(),"aud":"fleet",
                "iss":"issuer","client_id":"pub","scope":"publish",**overrides}
        token=jwt.encode(claims,keys,algorithm="RS256")
        return delivery.ingest(None,"POST",{"X-Compass-Publisher-Token":"Bearer "+token},fleet.encode(report()).encode())[0]
    assert submit()==200
    assert submit(aud="portal")==401
    assert submit(scope="read")==403
    assert submit(client_id="other")==403
    assert submit(client_id="local")==403


def test_overview_includes_all_500_registered_sources():
    db=Tables()
    for i in range(500):
        db.save("registry",{"publisher":str(i),"source":TENANT+str(i),"info":{"name":f"Tenant {i}","enabled":True}})
    master.accept(db,"0",{**report(),"tenancy":TENANT+"0"})
    cycle=report()["cycle"]
    status,overview=master.serve(db,"fleet-overview",{"cycle":cycle})
    assert status==200 and len(overview["tenancies"])==500
    assert sum(bool(t["complete"]) for t in overview["tenancies"])==1
    assert sum((t["complete"].get("counts") or {}).get("HIGH",0) for t in overview["tenancies"])==3
