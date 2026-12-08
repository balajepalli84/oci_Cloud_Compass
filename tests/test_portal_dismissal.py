import json
from datetime import datetime, timezone
from types import SimpleNamespace
from guard import admin, alert_hub
from guard.store import MemoryStore

def test_same_audit_change_has_one_popup_per_user_across_publishers():
    store = MemoryStore("alerts")
    svc = SimpleNamespace(store=store, config_store=MemoryStore("config"))
    stamp = datetime.now(timezone.utc).isoformat()
    ref = stamp[:10] + "/AD-004/" + "a"*64
    store.put_json("audit-detections/"+ref+".json", {"event_id":"change-1"})
    alert_hub.publish(store,"audit-detections","a"*64,"Policy detected","",stamp,links=[["detection",ref]])
    alert_hub.publish(store,"privileged-access","change-1","Policy changed","",stamp,
                      links=[["access-event",stamp[:7]+"/"+"b"*64]])
    def call(method,user,body=None):
        status,_,raw=admin.serve(svc,method,"/admin/api/admin/portal-alerts",
                                 {"x-admin-user":user},json.dumps(body).encode() if body else None)
        assert status==200,raw
        return json.loads(raw)
    first,=call("GET","one")["alerts"]
    assert first["links"]==[["profile","audit-"+"b"*64]]
    assert len(first["aliases"])==2
    ids=[first["event_id"],"cost-spike:"+stamp[:10]]
    for _ in range(2):
        assert call("POST","one",{"ids":ids})["dismissed"]
    assert call("GET","one")=={"alerts":[], "dismissedCosts":ids[1:]}
    assert len(call("GET","two")["alerts"])==1
    alert_hub.publish(store,"privileged-access","change-2","Policy changed","",stamp)
    alert_hub._recent.cache_clear()
    new,=call("GET","one")["alerts"]
    assert new["event_id"]!=first["event_id"]

