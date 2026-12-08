"""Portal alert publishers share a message contract, independent of their data stores."""
import hashlib
import json
from functools import lru_cache
from time import monotonic
from datetime import datetime, timedelta, timezone


def publish(store, source, event_id, title, message, at, *, links=()):
    key = hashlib.sha256((source+"|"+event_id).encode()).hexdigest()
    doc = {"event_id":key,"source":source,"title":title,"message":message,"event_time":at}
    if links:
        doc["links"] = list(links)
    store.put_new(f"portal-alerts/{at[:10]}/{key}.json", json.dumps(doc))


def recent(store):
    return _recent(store,int(monotonic()//20))


@lru_cache(maxsize=4)
def _recent(store, interval):
    from .high_risk_items import documents
    now = datetime.now(timezone.utc).date()
    items = []
    for offset in range(7):
        day = (now-timedelta(days=offset)).isoformat()
        items.extend(item for _,item in documents(store,f"portal-alerts/{day}/"))
    return sorted(items,key=lambda i:(i["event_time"],i["event_id"]),reverse=True)


def access_diff(before, after, rule, run):
    def grants(item):
        return sorted((g["source"],g["access"]) for g in item["grants"] if g["source"] != "client-secret-review")
    old = {i["id"]:i for i in before}
    events = []
    for rid in sorted(old.keys() | after.keys()):
        previous, current = old.get(rid), after.get(rid)
        if grants(current or {"grants":[]}) == grants(previous or {"grants":[]}):
            continue
        what = "Access changed" if previous and current else "Access detected" if current else "Access removed"
        item = current or previous
        if item["kind"] not in ("User","Group","Policy","Confidential application"):
            continue
        events.append({"id":rule+"|"+run+"|"+rid,"message":f"{what} · {item['kind']} · {item['name']}"})
    return events


def flush_access(store, snapshot):
    for event in snapshot.get("notifications",[]):
        publish(store,"privileged-access",event["id"],"Privileged access changed",event["message"],snapshot["published"], links=[["profile", event["id"].split("|",2)[-1]]])

def privileged_audit(store, event, record):
    """Notify on confirmed membership and credential changes affecting a known privileged identity."""
    op = record["operation"]
    if op not in {"addusertogroup","removeuserfromgroup","createusergroupmembership","deleteusergroupmembership",
                  "deletegroup","deleteuser","updateuserstate","createapikey","uploadapikey","deleteapikey",
                  "createauthtoken","deleteauthtoken","resetappclientsecret","creategrant","deletegrant"}:
        return
    if not str(event.get("status","")).startswith("2"):
        return
    from .privileged_access import profiles
    refs = {record["resource"].get("id"),event.get("resource_id")}
    for values in ((event.get("details") or {}),*(event.get("risk_state") or {}).values()):
        if isinstance(values,dict):
            refs.update(v for k,v in values.items() if k.lower() in {"userid","groupid","appid","granteeid","principalid","targetid","adminresourceid"} and isinstance(v,str))
    for p in profiles(store).values():
        if refs.intersection([p["id"],*p.get("aliases",[])]):
            publish(store,"privileged-access",str(record["event_id"]),"Privileged access changed",
                    f"{record['label']} · {p['name']}",record["event_time"], links=[["profile",p["id"]]])
            return
