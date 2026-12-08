"""High risk item evidence and time-limited Compass review decisions."""
import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

CROSS = re.compile(r"^\s*(?:admit|endorse)\s+", re.I)
KEY_ACCESS = re.compile(r"\b(?:key-family|keys|key-delegates|key-versions|vault-family|key_[a-z_]+|target\.key\.id)\b", re.I)
QUOTA = re.compile(r"^\s*set\s+(.*?)\s+quota\s+(\S+)\s+to\s+(\d+)\s+(in\s+.+)$", re.I)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def review_version(item):
    evidence = [item["id"], item["kind"], sorted((g["source"], g["access"]) for g in item["grants"])]
    return digest(json.dumps(evidence, sort_keys=True))


def review_status(item, review, now):
    if review and review.get("version") == review_version(item):
        if review.get("decision") == "deny":
            return "Rejected requests"
        if review.get("decision") == "grant" and review.get("until"):
            from .changes import parse_ts
            expiry = parse_ts(review["until"])
            if expiry and expiry > now:
                return "Granted"
    return "Attention Needed"


def limits(statements):
    result = {}
    for statement in statements:
        match = QUOTA.match(statement)
        if match:
            service, quota, amount, scope = match.groups()
            result[(service.lower(), quota.lower(), scope.lower())] = int(amount)
        zero = re.match(r"^\s*zero\s+(.*?)\s+quota\s+(\S+)\s+(in\s+.+)$", statement, re.I)
        if zero:
            result[tuple(v.lower() for v in zero.groups())] = 0
    return result


def audit_reasons(ev, record):
    if not str(ev.get("status") or "").startswith("2"):
        return []
    op = record["operation"]
    if op not in {"createpolicy","updatepolicy","deletepolicy","disablekey","createquota","updatequota","deletequota","createlimitsincreaserequest","createlimitincreaserequest","createservicelimitincreaserequest","requestservicelimitincrease"}:
        return []
    state = ev.get("risk_state") or ev.get("state_change") or {}
    before, after = [{s for s in (state.get(k) or {}).get("statements",[]) or [] if isinstance(s,str)} for k in ("previous", "current")]
    changed = before ^ after
    reasons = []
    if op in {"createpolicy","updatepolicy","deletepolicy"}:
        for pattern, reason in [(CROSS,"Cross-tenancy policy changed"),(KEY_ACCESS,"KMS access policy changed")]:
            if any(pattern.search(s) for s in changed):
                reasons.append(reason)
    if op == "disablekey":
        reasons.append("KMS key disabled")
    if op in {"createlimitsincreaserequest","createlimitincreaserequest","createservicelimitincreaserequest","requestservicelimitincrease"}:
        reasons.append("Service limit increase requested")
    if op in {"createquota","updatequota","deletequota"}:
        old, new = limits(before), limits(after)
        if any(v > old[k] for k,v in new.items() if k in old):
            reasons.append("Quota increased")
        elif old.keys() - new.keys() and (op == "deletequota" or isinstance(state.get("current"),dict) and "statements" in state["current"]):
            reasons.append("Quota restriction removed; review effective limit")
    return reasons


def capture(store, ev, record):
    reasons = audit_reasons(ev, record)
    if not reasons:
        return
    r = record["resource"]
    stamp = record["event_time"]
    eid = digest(str(record["event_id"]))
    item = {"id":"audit-"+eid,"resource_id":r.get("id"),"name":r.get("name") or r.get("id") or record["label"],
            "kind":"Audit change","created":stamp,"updated":stamp,"region":record.get("region") or ev.get("region"),
            "compartment":r.get("compartment_id"),"actor":(record.get("actor") or {}).get("principal_name"),
            "evidence":[{"field":d.get("path"),"previous":d.get("before"),"current":d.get("after")} for d in record.get("audit_diff",[]) if str(d.get("path","")).lower().split("[")[0] in {"statements","lifecyclestate","value","limitvalue","requestedvalue"} and not d.get("values_hidden")][:24],
            "grants":[{"access":reason,"source":record["event_name"]} for reason in reasons]}
    store.put_new("risk-events/"+stamp[:7]+"/"+eid+".json",json.dumps(item))
    from .alert_hub import publish
    publish(store, "privileged-access", str(record["event_id"]), "Privileged access warning",
            " · ".join([*reasons, item["name"]]), stamp, links=[["access-event",stamp[:7]+"/"+eid]])


def documents(store, prefix):
    if hasattr(store,"iter_json_objects"):
        yield from store.iter_json_objects(prefix)
    else:
        for key in store.list(prefix):
            yield key, store.get_json(key)


def inventory(svc):
    from .privileged_access import profiles
    result = profiles(svc.store)
    result.update(event_items(svc))
    return result


def event_items(svc):
    result = {}
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=30)
    months = {(now-timedelta(days=i)).strftime("%Y-%m") for i in (0,15,30)}
    for month in months:
        for _, item in documents(svc.store,"risk-events/"+month+"/"):
            if item["created"][:10] >= cutoff.date().isoformat():
                result[item["id"]] = item
    return result


def compute_items(daily, previous, day):
    from decimal import Decimal
    totals, metadata = {}, {}
    for stamp in (previous,day):
        items = {}
        rows = daily[stamp][0]
        has_usd = False
        for row in rows:
            if row[3] == "USD":
                has_usd = True
            if row[3] != "USD" or not str(row[5]).startswith("ocid1.instance."):
                continue
            rid = row[5]
            items[rid] = items.get(rid, Decimal(0)) + Decimal(str(row[-1]))
            metadata[rid] = row
        if not has_usd:
            return []
        totals[stamp] = items
    items = []
    for rid, current in totals[day].items():
        prior = totals[previous].get(rid, Decimal(0))
        if current-prior <= 50:
            continue
        row = metadata[rid]
        items.append({"id":"compute-"+day+"-"+digest(rid),"resource_id":rid,"name":(row[7] if len(row)>8 else None) or rid,
                      "kind":"Compute cost spike","created":day,"updated":day,"region":row[2],"compartment":row[6],
                      "grants":[{"access":"Daily instance cost rose by more than $50","source":"OCI FOCUS effective cost (USD)"}],
                      "cost":{"day":day,"previous_day":previous,"current":float(current),"previous":float(prior),"increase":float(current-prior)}})
    return items


def price_reference():
    return json.loads(Path(__file__).with_name("compute_prices.json").read_text(encoding="utf-8-sig"))

