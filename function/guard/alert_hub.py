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
    groups = {}
    for item in items:
        identity = item["event_id"]
        links = []
        for kind, ref in item.get("links", []):
            if kind == "access-event":
                links.append(["profile", "audit-" + ref.rsplit("/", 1)[-1]])
            else:
                links.append([kind, ref])
            if kind == "detection" and "/AD-040/" not in ref and item["source"] == "audit-detections":
                identity = _audit_identity(store, ref) or identity
        group = groups.setdefault(identity, {**item, "event_id":identity, "aliases":[], "links":[]})
        if item["source"] == "privileged-access":
            group.update(title=item["title"], message=item["message"])
        if item["event_id"] not in group["aliases"]:
            group["aliases"].append(item["event_id"])
        for link in links:
            if link not in group["links"]:
                group["links"].append(link)
    for group in groups.values():
        profiles = [link for link in group["links"] if link[0] == "profile"]
        if profiles:
            group["links"] = [link for link in profiles if not link[1].startswith("audit-")] or profiles
    items = groups.values()
    return sorted(items,key=lambda i:(i["event_time"],i["event_id"]),reverse=True)


@lru_cache(maxsize=2048)
def _audit_identity(store, ref):
    incident = store.get_json("audit-detections/" + ref + ".json") or {}
    eid = incident.get("event_id")
    return hashlib.sha256(("privileged-access|" + eid).encode()).hexdigest() if eid else None


def dismissal_key(subject):
    return "portal-dismissals/" + hashlib.sha256(subject.encode()).hexdigest() + ".json"


def acknowledge(store, subject, ids):
    from time import time
    key = dismissal_key(subject)
    now = int(time())
    for _ in range(5):
        raw, etag = store.get_with_etag(key)
        prior = json.loads(raw) if raw else {}
        saved = {k:v for k,v in prior.items() if v >= now - 14*86400 or k.startswith("cost-spike:")}
        saved.update(dict.fromkeys(ids, now))
        body = json.dumps(saved)
        if (store.put_if_match(key, body, etag) if raw else store.put_new(key, body)):
            return True
    return False


def access_diff(before, after, rule, run):
    def grants(item):
        result = {}
        for grant in item["grants"]:
            if grant["source"] == "client-secret-review":
                continue
            for statement in set(grant.get("policy_statements") or [""]):
                key = (grant["source"], grant["access"], statement)
                result[key] = {k: grant[k] for k in ("access", "source", "source_label", "policy_name", "policy_id", "group_ocid", "role_id") if grant.get(k)}
                if statement:
                    result[key]["statement"] = statement
        return result
    old = {i["id"]:i for i in before}
    events = []
    for rid in sorted(old.keys() | after.keys()):
        previous, current = old.get(rid), after.get(rid)
        before_grants = grants(previous or {"grants":[]})
        after_grants = grants(current or {"grants":[]})
        if before_grants.keys() == after_grants.keys():
            continue
        what = "Access changed" if previous and current else "Access detected" if current else "Access removed"
        item = current or previous
        if item["kind"] not in ("User","Group","Policy","Confidential application"):
            continue
        events.append({"id":rule+"|"+run+"|"+rid,"message":f"{what} · {item['kind']} · {item['name']}",
                       "added": [after_grants[k] for k in sorted(after_grants.keys() - before_grants.keys())],
                       "removed": [before_grants[k] for k in sorted(before_grants.keys() - after_grants.keys())]})
    return events


def grant_history_prefix(identity):
    return "portal-alerts/grant-history/" + hashlib.sha256(identity.encode()).hexdigest() + "/"


def flush_access(store, snapshot):
    for event in snapshot.get("notifications",[]):
        if "added" in event:
            rule, run, rid = event["id"].split("|", 2)
            key = grant_history_prefix(rid) + hashlib.sha256(event["id"].encode()).hexdigest() + ".json"
            store.put_new(key, json.dumps({"id": event["id"], "at": snapshot["published"], "rule": rule,
                                           "run": run, "added": event["added"], "removed": event["removed"]}))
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
