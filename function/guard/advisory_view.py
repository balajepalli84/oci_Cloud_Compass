"""Read enabled advisory findings from their published inventories."""
import json
import re
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from threading import Lock
from datetime import datetime, timezone

from . import advisor, advisory_inventory, high_risk_items, privileged_access, viewer

PAGE_SIZE = 250
_ACCESS_LOCK = Lock()
_ACCESS_CACHE = {}


def _window(rows, version, token):
    offset = 0
    if token:
        stamp, separator, number = token.rpartition("|")
        if not separator or stamp != version or not number.isascii() or not number.isdecimal() or len(number) > 9:
            raise ValueError("The advisory inventory changed. Refresh the findings.")
        offset = int(number)
    end = offset + PAGE_SIZE
    return rows[offset:end], f"{version}|{end}" if len(rows) > end else None


def _tag(rows, rule_id, observed):
    return [{**row, "rule_id":rule_id, "observed":row.get("observed") or observed} for row in rows]


def page(svc, source, token):
    enabled = {r["id"]: r for r in advisor.rules(svc.config_store) if r["enabled"]}
    if source == "certificates":
        if advisor.RULE not in enabled:
            return {"items":[], "rule_ids":list(enabled)}
        snapshot = svc.store.get_json(advisor.SNAPSHOT)
        if snapshot is None:
            return {"items":[], "rule_ids":list(enabled)}
        rows, after = _window(snapshot["items"], snapshot["started"], token)
        return {"items":_tag(rows, advisor.RULE, snapshot["started"]), "next":after, "rule_ids":list(enabled)}
    if source == "security":
        # Older portal builds may still request the retired configuration feed.
        return {"items":[]}
    if source != "native":
        raise ValueError("Unknown advisory source.")
    rule_ids = [rid for rid,r in advisor.CATALOG.items() if rid != advisor.RULE and not r.get("cis")]
    number, _, cursor = (token or "0|").partition("|")
    if not number.isascii() or not number.isdecimal() or len(number) > 3 or int(number) >= len(rule_ids):
        raise ValueError("Invalid advisory cursor.")
    index = int(number)
    items, unavailable = [], []
    excluded = {}
    snapshot = None
    populated = 0
    # Keep the original five-page payload bound. Empty and disabled rules
    # can advance within this request without another browser round trip.
    from .db.backend import selected_mysql
    for _ in range(24 if selected_mysql() else 5):
        if index == len(rule_ids) or populated == 5:
            break
        rid = rule_ids[index]
        if rid in enabled:
            result = advisory_inventory.read(svc.store, rid, cursor or None)
            rows = result["items"]
            if rows:
                populated += 1
            overlap = enabled[rid].get("overlap_rule")
            if rows and overlap:
                if overlap not in excluded:
                    if snapshot is None:
                        snapshot = svc.store.get_json(viewer.OVERVIEW_SNAPSHOT) or {}
                    excluded[overlap] = {f.get("resource_id") for f in snapshot.get("findings", [])
                                         if f.get("rule_id") == overlap and f.get("resource_id")}
                rows = [row for row in rows if row.get("id") not in excluded[overlap]]
            items.extend(_tag(rows, rid, result.get("started")))
            if not cursor and result.get("unavailable"):
                unavailable.append(rid)
            cursor = result.get("next")
            if cursor:
                continue
        index += 1
        cursor = None
    return {"items":items, "unavailable":unavailable,
            "next":f"{index}|{cursor or ''}" if index < len(rule_ids) else None}


SUPPRESSIONS = "advisory/suppressions.json"


def review(store, payload, user):
    if not isinstance(payload, dict):
        raise ValueError("Choose an advisory finding.")
    rule = payload.get("rule")
    target = payload.get("resource")
    state = payload.get("state")
    reason = payload.get("reason", "")
    if (not isinstance(rule, str) or rule not in advisor.CATALOG or advisor.CATALOG[rule].get("cis")
            or advisor.CATALOG[rule].get("configuration_rule") or not isinstance(target, str)
            or not 0 < len(target.strip()) <= 1024 or state not in ("Active", "Suppressed")
            or not isinstance(reason, str) or len(reason) > 1000 or (state == "Suppressed" and not reason.strip())):
        raise ValueError("Choose an advisory finding and enter a suppression reason.")
    key = rule + "|" + target
    for _ in range(3):
        raw, version = store.get_with_etag(SUPPRESSIONS)
        items = json.loads(raw) if raw else {}
        old = items.get(key)
        if (state == "Suppressed") == bool(old):
            return key, old, old, version
        if state == "Suppressed":
            items[key] = {"reason": reason.strip(), "by": user, "at": datetime.now(timezone.utc).isoformat()}
        else:
            del items[key]
        body = json.dumps(items, separators=(",", ":"))
        if (store.put_if_match(SUPPRESSIONS, body, version) if version else store.put_new(SUPPRESSIONS, body)):
            return key, old, items.get(key), version
    raise RuntimeError("Advisory reviews changed concurrently. Retry the update.")


def diagnostics(svc):
    scan = svc.store.get_json(viewer.CIS_SCAN_SNAPSHOT) or {}
    issues = [f"{r['rule_id']} — {r['reason']}" for r in scan.get("unassessed", [])
              if r.get("reason") and r.get("rule_id")]
    def inspect(rule):
        local = rule["id"] == advisor.RULE
        path = advisor.SNAPSHOT if local else f"{advisory_inventory.PREFIX}/{rule['id']}.json"
        doc = svc.store.get_json(path) or {}
        messages = list(doc.get("errors", []))
        if not messages and not (doc.get("started") if local else doc.get("pages")):
            messages.append("Waiting for the first inventory.")
        return [rule["title"] + " — " + msg for msg in messages]
    with ThreadPoolExecutor(max_workers=4) as pool:
        for group in pool.map(inspect, [r for r in advisor.rules(svc.config_store) if r["enabled"]]):
            issues.extend(group)
    return {"issues": list(dict.fromkeys(issues))}


def _access_index(svc):
    # A short-lived projection of the same inventories displayed in Privileged Access.
    # Retain only display labels, linking IDs and the reason for an exact match.
    key = (svc.ctx.tenancy_id, getattr(svc.store, "bucket", None))
    with _ACCESS_LOCK:
        cached = _ACCESS_CACHE.get(key)
        if cached and time.monotonic() - cached[0] < 90:
            return cached[1]
        by_id = defaultdict(list)
        with ThreadPoolExecutor(max_workers=2) as pool:
            profiles = pool.submit(privileged_access.profiles, svc.store)
            events = pool.submit(high_risk_items.event_items, svc)
            for p in profiles.result().values():
                links = {}
                for grant in p.get("grants", []):
                    for part in (grant.get("source") or "").split("/"):
                        if part.startswith("ocid1."):
                            links[part] = "Referenced in the access grant"
                    for field, reason in (("group_ocid", "Group granting this access"), ("policy_id", "Policy granting this access"),
                                          ("role_id", "Role assigned by this grant")):
                        if grant.get(field):
                            links[grant[field]] = reason
                    for statement in grant.get("policy_statements") or []:
                        if isinstance(statement, str):
                            for ocid in re.findall(r"\bocid1\.[\w.-]*[\w-]", statement):
                                links.setdefault(ocid, "Resource named in the granting policy")
                for rid in (p["id"], p.get("resource_id"), *(p.get("aliases") or [])):
                    if rid:
                        links[rid] = "Privileged profile for this identity"
                for rid, reason in links.items():
                    by_id[rid].append({"profile":p["id"], "name":p["name"], "kind":p["kind"], "reason":reason})
            for ev in events.result().values():
                if ev.get("resource_id"):
                    by_id[ev["resource_id"]].append({"event":ev["created"][:7]+"/"+ev["id"].removeprefix("audit-"),
                        "name":ev["name"], "kind":ev["kind"], "reason":", ".join(g["access"] for g in ev["grants"])})
        if len(_ACCESS_CACHE) >= 4:
            _ACCESS_CACHE.clear()
        _ACCESS_CACHE[key] = time.monotonic(), by_id
        return by_id


def related_access(svc, rid, actors):
    if len(actors) > 16 or any(len(i) > 512 or not re.fullmatch(r"ocid1\.[\w.-]+", i) for i in [rid, *actors]):
        raise ValueError("Invalid resource or Audit actor identifier.")
    index = _access_index(svc)
    rows = list(index.get(rid, []))
    for actor in dict.fromkeys(actors):
        for row in index.get(actor, []):
            if row["reason"] == "Privileged profile for this identity" and actor != rid:
                rows.append({**row, "reason":"Recorded Audit actor for this resource", "actor":actor})
    return {"items":rows}
