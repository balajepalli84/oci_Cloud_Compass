"""Read enabled advisory findings from their published inventories."""
import re
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from threading import Lock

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
            return {"items":[], "rule_ids":list(enabled), "errors":["Certificate inventory has not run yet."]}
        rows, after = _window(snapshot["items"], snapshot["started"], token)
        return {"items":_tag(rows, advisor.RULE, snapshot["started"]), "next":after, "rule_ids":list(enabled),
                "errors":snapshot.get("errors", []) if not token else []}
    if source == "security":
        controls = {r["cis"]: r for r in enabled.values() if r.get("cis")}
        if not controls:
            return {"items":[]}
        snapshot = svc.store.get_json(viewer.OVERVIEW_SNAPSHOT)
        if snapshot is None:
            return {"items":[], "errors":["The security scan has not published findings yet."]}
        matching = [r for r in snapshot["findings"] if r.get("rule_id") in controls]
        rows, after = _window(matching, snapshot["built_at"], token)
        visible = viewer.apply_suppressions(svc, {"findings":rows})["findings"]
        issues = []
        if not token:
            scan = svc.store.get_json(viewer.CIS_SCAN_SNAPSHOT) or {}
            reasons = {item["rule_id"]:item["reason"] for item in scan.get("unassessed", [])}
            for code, rule in controls.items():
                if scan.get("outcomes", {}).get(code) in (None, "Incomplete"):
                    issues.append(rule["title"] + " — " + reasons.get(code, "The latest scan has no complete assessment."))
        return {"items":[{"key":r["key"], "id":r["resource_id"], "name":r.get("resource_name") or r["resource_id"],
                          "region":r.get("region"), "compartment":r.get("compartment_path"),
                          "rule_id":controls[r["rule_id"]]["id"], "resource_type":r.get("resource_type"),
                          "observed":r.get("lastSeen") or snapshot["built_at"], "evidence":r.get("message")}
                         for r in visible if r["status"] in ("OPEN", "NEW")], "next":after, "errors":issues}
    if source != "native":
        raise ValueError("Unknown advisory source.")
    rule_ids = [rid for rid,r in advisor.CATALOG.items() if rid != advisor.RULE and not r.get("cis")]
    number, _, cursor = (token or "0|").partition("|")
    if not number.isascii() or not number.isdecimal() or len(number) > 3 or int(number) >= len(rule_ids):
        raise ValueError("Invalid advisory cursor.")
    index = int(number)
    items, errors, unavailable = [], [], []
    for _ in range(5):
        if index == len(rule_ids):
            break
        rid = rule_ids[index]
        if rid in enabled:
            result = advisory_inventory.read(svc.store, rid, cursor or None)
            items.extend(_tag(result["items"], rid, result.get("started")))
            if not cursor:
                if result.get("unavailable"):
                    unavailable.append(rid)
                errors.extend(enabled[rid]["title"] + " — " + msg for msg in result.get("errors", []))
                if result.get("pending"):
                    errors.append(enabled[rid]["title"] + " — Waiting for the first scan.")
            cursor = result.get("next")
            if cursor:
                continue
        index += 1
        cursor = None
    return {"items":items, "errors":errors, "unavailable":unavailable,
            "next":f"{index}|{cursor or ''}" if index < len(rule_ids) else None}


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
