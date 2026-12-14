"""Portal alert publishers share a message contract, independent of their data stores."""
import hashlib
import json
from functools import lru_cache
from time import monotonic
from datetime import datetime, timedelta, timezone


ACCESS_WARNING = "Privileged access warning"


def alert_id(source, event_id):
    return hashlib.sha256((source+"|"+str(event_id)).encode()).hexdigest()


def publish(store, source, event_id, title, message, at, *, links=(), activity=None):
    key = alert_id(source, event_id)
    doc = {"event_id":key,"source":source,"title":title,"message":message,"event_time":at}
    if links:
        doc["links"] = list(links)
    if activity:
        doc.update(resource=activity["resource"], activity=activity)
    store.put_new(f"portal-alerts/{at[:10]}/{key}.json", json.dumps(doc))


def publish_access_warning(store, event, message, *, links=(), record=None):
    from .events import activity_category, activity_record

    if record is None:
        category, operation = activity_category({"action": None, "event_type": "", **event}) or (
            "Users & groups", event.get("app_operation") or str(event.get("event_name") or "IAM update").lower())
        _, record = activity_record(event, category, operation)
    at, event_id = record["event_time"], record["event_id"]
    publish(store, "privileged-access", event_id, ACCESS_WARNING, message, at,
            links=links, activity=_warning_evidence(record))


def _warning_evidence(record):
    from .activity import identity_values
    from .changes import audit_field_diff
    from .viewer import _compact_activity

    identity, before, after = identity_values(record.get("details") or {})
    resource = dict(record["resource"])
    if isinstance(name := identity.get("adminResourceName"), str) and name:
        resource["name"] = name[:300]
    if isinstance(ocid := identity.get("adminResourceOcid"), str) and ocid.startswith("ocid1."):
        resource["id"] = ocid[:512]
    elif not resource.get("id") and isinstance(target := identity.get("adminResourceId"), str):
        resource["id"] = target[:512]
    changes = list(record.get("audit_diff") or [])
    if before is not None and after is not None:
        known = {row["path"] for row in changes}
        changes.extend(row for row in audit_field_diff(before, after) if row["path"] not in known)
    evidence = _compact_activity({**record, "resource": resource, "audit_diff": changes}, include_values=True)
    evidence.pop("details", None)
    return evidence


def legacy_access_warning(svc, alert):
    """Match an older warning to its exact Audit event in the retained Activity index."""
    from .changes import parse_ts

    reader = getattr(svc, "v3_reader", None)
    stamp = parse_ts(alert["event_time"])
    if reader is None or stamp is None:
        return None
    second = int(stamp.timestamp()) * 1000
    record = _access_events_at(reader, second).get(alert["event_id"])
    return _warning_evidence(record) if record else None


@lru_cache(maxsize=128)
def _access_events_at(reader, second):
    out, after = {}, ""
    while True:
        page = reader.history("activity", None, 0, 200, after, lambda record: record,
                              bounds=(second, second + 999))
        for record in page["rows"]:
            if record.get("source") == "audit-log":
                out[alert_id("privileged-access", record["event_id"])] = record
        after = page.get("after")
        if not after:
            return out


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
        summary = {k: v for k, v in item.items() if k != "activity"}
        group = groups.setdefault(identity, {**summary, "event_id":identity, "aliases":[], "links":[]})
        if item["source"] == "privileged-access":
            group.update(title=item["title"], message=item["message"])
            if item.get("resource"):
                group["resource"] = item["resource"]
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
