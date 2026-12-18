"""Privileged access inventories and the Audit records that explain changes to them."""
import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from .changes import parse_ts
from .db import keys

from .pa_catalog import ELEVATED_APP_ROLES, LEGACY_IDS, PRIORITIES

RULES = tuple(LEGACY_IDS)
ALERTS = "privileged-access/policy-alerts.json"
UPDATES = "risk-events/profile-updates/"
AUDIT_RULES = {
    "Cross-tenancy policy changed": "PA-1.3",
    "KMS access policy changed": "PA-1.4",
    "KMS key disabled": "PA-1.4",
    "Service limit increase requested": "PA-1.5",
    "Quota increased": "PA-1.5",
    "Quota restriction removed; review effective limit": "PA-1.5",
}


def inventory_key(rule):
    return f"privileged-access/{LEGACY_IDS.get(rule, rule)}.json"


def has_privileged_profile(profile):
    if profile["kind"] != "Confidential application":
        return True
    # A client secret, scope, or arbitrary role ID is not evidence of privilege.
    return any(grant.get("access") in ELEVATED_APP_ROLES
               for grant in profile.get("grants", []))


def publish_profiles(store, rule, run, findings):
    profiles = {}
    for f in findings:
        identity = f["resource_id"]
        d = f["details"]
        p = profiles.setdefault(identity, {"id":identity, "name":f["resource_name"], "kind":d["principal_type"],
            "credentials":d.get("credentials",[]), "credential_note":d.get("credential_note"),
            "compartment":f.get("compartment_id"), "region":d.get("home_region"),
            "domain_id":d.get("domain_id"), "domain":d.get("domain"), "created":d.get("created"), "updated":d.get("updated"),
            "aliases":[a for a in [d.get("scim_id"),d.get("client_id")] if a and a != identity], "grants":[]})
        for field in ("application_roles","oauth_scopes","scope_trust","active"):
            if field in d:
                p[field] = d[field]
        grant = {"access":d["access"],"source":d["source"]}
        grant.update({k:d[k] for k in ("policy_id", "policy_name", "policy_tenancy_id", "policy_statements", "source_label", "group_ocid", "role_id") if d.get(k)})
        policy = grant.get("policy_id") or next((v for v in d["source"].split("/") if v.startswith("ocid1.policy.")), None)
        if policy or p["kind"] == "Policy":
            grant["policy_id"] = policy or identity
        p["grants"].append(grant)
    profiles = {rid: p for rid, p in profiles.items() if has_privileged_profile(p)}
    key = inventory_key(rule)
    from .alert_hub import access_diff, flush_access
    for _ in range(5):
        raw, tag = store.get_with_etag(key)
        previous = json.loads(raw) if raw else {}
        flush_access(store,previous)
        if previous.get("run","") >= run:
            return
        snapshot = {"run":run,"profiles":list(profiles.values()),"published":datetime.now(timezone.utc).isoformat(),"notifications":access_diff(previous["profiles"],profiles,rule,run) if raw else []}
        body = json.dumps(snapshot)
        if store.put_if_match(key,body,tag) if raw else store.put_new(key,body):
            flush_access(store,snapshot)
            return
    raise RuntimeError("Privileged identity inventory changed during publication")


def profiles(store):
    result = {}
    for rule in RULES:
        snapshot = store.get_json(inventory_key(rule)) or {}
        for item in snapshot.get("profiles", []):
            p = {**item, "grants": [dict(g, rule_id=rule) for g in item["grants"]],
                 "last_checked": snapshot.get("published")}
            if p["id"] in result:
                current = result[p["id"]]
                current["grants"].extend(p["grants"])
                current["last_checked"] = latest(current.get("last_checked"), p["last_checked"])
                current["updated"] = latest(current.get("updated"), p.get("updated"))
            else:
                result[p["id"]] = p
    # Older inventories encoded group and policy IDs in the grant source.
    result = {rid: profile for rid, profile in result.items() if has_privileged_profile(profile)}
    policies = {p["id"]:p["name"] for p in result.values() if p["kind"] == "Policy"}
    for p in result.values():
        for grant in p["grants"]:
            if not grant.get("policy_id"):
                pid = next((part for part in grant["source"].split("/") if part.startswith("ocid1.policy.")), None)
                if pid or p["kind"] == "Policy":
                    grant["policy_id"] = pid or p["id"]
            if grant.get("policy_id") in policies:
                grant.setdefault("policy_name", policies[grant["policy_id"]])
    return result


def latest(*values):
    return max((value for value in values if parse_ts(value)), key=parse_ts, default=None)


def profile_update(events, store):
    """Project successful IAM mutations onto known profiles, using CAS per touched shard."""
    from .activity import identity_values

    candidates = []
    for ev in events:
        if ev.get("source") != "audit-log":
            continue
        details, _, _ = identity_values(ev.get("details") or {})
        domain_op = str(details.get("eventId") or "").lower()
        op = (ev.get("app_operation") or ev.get("event_name") or "").lower()
        if not (re.match(r"^(?:create|update|delete|add|remove|activate|deactivate|patch|put|reset|regenerate|upload|enable|disable)", op)
                or domain_op.endswith(".success") and re.search(r"\.(?:create|update|delete|activated|deactivated|add|remove)\.", domain_op)):
            continue
        status = ev.get("status")
        if not (re.fullmatch(r"2\d\d", str(status)) or status is None and domain_op.endswith(".success")):
            continue
        at = parse_ts(ev.get("event_time"))
        if not at:
            continue
        targets = {value for value in (ev.get("resource_id"), details.get("adminResourceId"), details.get("userId"),
                   details.get("appId"), details.get("groupId"), details.get("targetId")) if isinstance(value, str) and value}
        if targets and (domain_op or "identity" in str(ev.get("event_type")).lower() or any(
                target.startswith(("ocid1.user.", "ocid1.group.", "ocid1.policy.", "ocid1.domainapp.", "ocid1.app."))
                for target in targets)):
            candidates.append((at.isoformat(), op, targets, ev))
    if not candidates:
        return

    index = {}
    direct = {}
    for p in profiles(store).values():
        rid = p["id"]
        identities = {rid, *p.get("aliases", [])}
        dependencies = {g.get(k) for g in p["grants"] for k in ("policy_id", "group_ocid", "role_id")}
        for target in (identities | dependencies) - {None, ""}:
            index.setdefault(target, set()).add(rid)
        if p["kind"] == "Confidential application":
            for target in identities:
                direct.setdefault(target, set()).add(rid)
    shards = {}
    for at, op, targets, event in candidates:
        affected = set().union(*(index.get(target, set()) for target in targets))
        if affected and event.get("event_id"):
            from .alert_hub import publish_access_warning
            publish_access_warning(store, event, f"{op} · {len(affected)} affected privileged profile(s)",
                                   links=[["profile", rid] for rid in sorted(affected)])
        apps = set().union(*(direct.get(target, set()) for target in targets))
        for rid in affected:
            shard = keys.digest(rid, 1)
            row = shards.setdefault(shard, {}).setdefault(rid, {})
            row["at"] = latest(row.get("at"), at)
            if rid in apps and op in ("activateapp", "deactivateapp", "deleteapp") and latest(row.get("state_at"), at) == at:
                row.update(active=op == "activateapp", state_at=at)
    cutoff = datetime.now(timezone.utc) - timedelta(days=30)
    for shard, additions in shards.items():
        key = UPDATES + shard + ".json"
        for _ in range(5):
            raw, tag = store.get_with_etag(key)
            rows = {rid: row for rid, row in (json.loads(raw) if raw else {}).items() if parse_ts(row["at"]) >= cutoff}
            for rid, new in additions.items():
                row = rows.setdefault(rid, {})
                row["at"] = latest(row.get("at"), new["at"])
                if new.get("state_at") and latest(row.get("state_at"), new["state_at"]) == new["state_at"]:
                    row.update(active=new["active"], state_at=new["state_at"])
            body = json.dumps(rows, separators=(",", ":"))
            if body == raw or (store.put_if_match(key, body, tag) if raw else store.put_new(key, body)):
                break
        else:
            raise RuntimeError("Concurrent update to privileged profile Audit timestamps")


def with_priorities(rows, configured, store=None):
    rows = list(rows)
    updates = {}
    if store is not None:
        with ThreadPoolExecutor(max_workers=4) as pool:
            for shard in pool.map(store.get_json, store.list(UPDATES)):
                updates.update(shard or {})
    now = datetime.now(timezone.utc)
    for p in rows:
        update = updates.get(p["id"], {})
        rotation = parse_ts((p.get("secret_rotation") or {}).get("rotated_at"))
        p["last_updated"] = latest(p.get("updated"), p.get("last_checked"), update.get("at"),
                                   (p.get("secret_rotation") or {}).get("rotated_at"))
        rules = {
            "PA-1.6" if grant["access"] == "Client secret rotation review" else
            AUDIT_RULES.get(grant["access"], grant.get("rule_id"))
            for grant in p["grants"]
        }
        if p["kind"] == "Confidential application":
            if update.get("state_at") and latest(p.get("last_checked"), update["state_at"]) == update["state_at"]:
                p["active"] = update["active"]
            if not rotation or now - rotation >= timedelta(days=90):
                rules.add("PA-1.6")
        p["priority"] = ("LOW" if p["kind"] == "Confidential application" and p.get("active") is False else
                         min((configured[r] for r in rules if r in configured), key=PRIORITIES.index, default="MEDIUM"))
    return rows


ROTATIONS = "privileged-access/secret-rotations/"


def record_secret_rotation(store, ev):
    """Record only a successful rotation and its target, never the credential or request body."""
    from .activity import identity_values
    from .changes import parse_ts
    from datetime import timezone
    details, _, added = identity_values(ev.get("details") or {})
    path = str(ev.get("path") or "").split("?", 1)[0]
    endpoint = re.search(r"/admin/v1/AppClientSecretRegenerator(?:/([^/]+))?/?$", path, re.I)
    operations = {str(value or "").casefold() for value in
                  (ev.get("event_name"), str(ev.get("event_type") or "").split(".")[-1], details.get("eventId"))}
    rotation = bool(endpoint or operations.intersection({
        "resetappclientsecret", "regenerateappclientsecret", "createappclientsecretregenerator",
        "getappclientsecretregenerator", "admin.appclientsecretregenerator.create.success"}))
    if not rotation:
        return False
    if ev.get("source") != "audit-log" or not re.fullmatch(r"2\d\d", str(ev.get("status"))):
        return True
    when = parse_ts(ev.get("event_time"))
    if when is None:
        return True
    target = (endpoint[1] if endpoint else None) or details.get("appId") or (added.get("appId") if isinstance(added,dict) else None) or details.get("adminResourceId")
    ids = [target]
    rid = ev.get("resource_id") or ""
    if isinstance(rid, str) and rid.startswith(("ocid1.domainapp.","ocid1.app.")):
        ids.append(rid)
    for app in {v for v in ids if isinstance(v,str) and re.fullmatch(r"[A-Za-z0-9._-]{1,512}",v)}:
        key = ROTATIONS + keys.digest(app, 40) + ".json"
        rec = {"app":app, "rotated_at":when.astimezone(timezone.utc).isoformat(timespec="microseconds"), "event_id":ev.get("event_id"), "region":ev.get("region")}
        for _ in range(5):
            raw, tag = store.get_with_etag(key)
            if raw and parse_ts(json.loads(raw)["rotated_at"]) >= when:
                break
            if store.put_if_match(key,json.dumps(rec),tag) if raw else store.put_new(key,json.dumps(rec)):
                break
        else:
            raise RuntimeError("Concurrent update to application rotation evidence")
    if ev.get("event_id") and any(app in ids for profile in profiles(store).values()
                                 if profile["kind"] == "Confidential application"
                                 for app in (profile["id"], *profile.get("aliases", [])) if app):
        from .alert_hub import publish_access_warning
        publish_access_warning(store, ev, "Client secret rotated on a privileged application",
                               links=[["profile",p["id"]] for p in profiles(store).values() if p["kind"] == "Confidential application" and set(ids).intersection([p["id"], *p.get("aliases",[])])])
    return True


def attach_secret_dates(store, rows):
    apps = [p for p in rows if p["kind"] == "Confidential application"]
    if not apps:
        return
    rotations = {r["app"]: r for _,r in store.iter_json_objects(ROTATIONS)} if hasattr(store,"iter_json_objects") else {
        r["app"]:r for key in store.list(ROTATIONS) if (r := store.get_json(key))}
    for p in apps:
        evidence = [rotations[k] for k in [p["id"],*(p.get("aliases") or [])[:1]] if k in rotations]
        p["secret_rotation"] = max(evidence,key=lambda r:r["rotated_at"]) if evidence else None


def policy_change(store, ev, record):
    if record["operation"] not in ("createpolicy","updatepolicy","deletepolicy") or not str(ev.get("status")).startswith("2"):
        return
    rid = record["resource"]["id"]
    if not rid:
        return
    known = (store.get_json(inventory_key("PA-1.2")) or {}).get("profiles", [])
    from .builtin_plugins_policy import privileged_statement
    states = (ev.get("state_change") or {}).values()
    if not any(p["id"] == rid and p["kind"] == "Policy" for p in known) and not any(
            privileged_statement(s) for state in states for s in (state or {}).get("statements", []) if isinstance(s,str)):
        return
    item = {k: record[k] for k in ("event_id","event_time","operation","resource")}
    from .alert_hub import publish
    publish(store,"privileged-access",str(item["event_id"]),"Privileged policy changed",f"{record['operation']} · {record['resource'].get('name') or rid}",item["event_time"], links=[["profile",rid]])
    for _ in range(5):
        raw, tag = store.get_with_etag(ALERTS)
        alerts = json.loads(raw) if raw else []
        if any(a["event_id"] == item["event_id"] for a in alerts):
            return
        payload = json.dumps(sorted([item,*alerts], key=lambda a:a["event_time"],reverse=True)[:100])
        if store.put_if_match(ALERTS,payload,tag) if raw else store.put_new(ALERTS,payload):
            return
    raise RuntimeError("Could not record privileged policy change")


def activity(reader, profile, direction, before):
    repo = reader.repos.activity
    identities = [profile["id"], *profile.get("aliases", [])]
    if direction == "target":
        identities.extend(a for c in profile.get("credentials",[]) for a in (c.get("ocid"),c.get("id")) if a)
    seen = {}
    for identity in set(identities):
        binds = {"tid":reader.tid}
        if direction == "actor":
            binds["actor"] = keys.short(identity)
            condition = "t.actor_key = $actor"
            hint = f"/*+ FORCE_INDEX({repo.table} ev_actor) */"
            order = "t.rtime,t.rkey,t.eid"
        else:
            binds["resource"] = keys.rkey(identity)
            condition = "t.rkey = $resource"
            hint = ""
            order = "t.rtime,t.eid"
        if before:
            rt,rk,eid = before
            binds.update(rt=rt,eid=eid)
            if direction == "actor":
                binds["rk"] = rk
                condition += " AND (t.rtime > $rt OR (t.rtime = $rt AND (t.rkey > $rk OR (t.rkey = $rk AND t.eid > $eid))))"
            else:
                same = "t.eid > $eid" if binds["resource"] == rk else ("true" if binds["resource"] > rk else "false")
                if "$eid" not in same:
                    binds.pop("eid")
                condition += f" AND (t.rtime > $rt OR (t.rtime = $rt AND {same}))"
        sql = f"SELECT {hint} t.rtime,t.rkey,t.eid,t.record FROM {repo.table} t WHERE t.tid = $tid AND {condition} ORDER BY {order} LIMIT 51"
        for row in repo.db.query(sql,binds):
            rec = row["record"]
            seen[(row["rtime"],row["rkey"],row["eid"])] = {k:rec.get(k) for k in ("event_time","event_name","label","operation","actor","resource","region","source")}
    ordered = sorted(seen)
    return {"rows":[seen[k] for k in ordered[:50]], "next":ordered[49] if len(ordered)>50 else None}


def live_audit(svc, profile, payload):
    """One UTC day in one subscribed region, including reads and unsuccessful calls."""
    from datetime import date, datetime, time, timedelta, timezone
    import oci
    day = date.fromisoformat(payload["day"])
    region = payload["region"]
    if region not in svc.ctx.subscribed_regions() or day > datetime.now(timezone.utc).date():
        raise ValueError("Choose a subscribed region and a past or current UTC day.")
    start = datetime.combine(day,time.min,timezone.utc)
    end = min(start + timedelta(days=1), datetime.now(timezone.utc))
    direction = payload["direction"]
    fields = ["data.identity.principalId","data.identity.callerId"] if direction == "actor" else ["data.resourceId","data.additionalDetails.userId","data.additionalDetails.appId","data.additionalDetails.adminResourceId","data.additionalDetails.targetId"]
    aliases = [profile["id"], *profile.get("aliases",[])]
    if direction == "target":
        aliases.extend(x for c in profile.get("credentials",[]) for x in (c.get("ocid"),c.get("id")) if x)
    predicates = [f"{field} = '{value}'" for value in sorted(set(aliases)) if re.fullmatch(r"[A-Za-z0-9._:/-]{1,512}",value) for field in fields]
    if not predicates:
        return {"rows":[], "next":None}
    query = f'search "{svc.ctx.tenancy_id}/_Audit_Include_Subcompartment" | ' + " or ".join(predicates) + " | sort by datetime desc"
    client = svc.ctx.client(oci.loggingsearch.LogSearchClient,region,timeout=(2,22),retry_strategy=oci.retry.NoneRetryStrategy())
    request = oci.loggingsearch.models.SearchLogsDetails(time_start=start,time_end=end,search_query=query,is_return_field_info=False)
    response = client.search_logs(request,limit=50, **({"page":payload["next"]} if payload.get("next") else {}))
    rows = []
    for item in response.data.results:
        ev = item.data.get("logContent") or {}
        data = ev.get("data") or {}
        who = data.get("identity") or {}
        from .activity import identity_values
        identity_event, _, _ = identity_values(data.get("additionalDetails") or {})
        operation = identity_event.get("eventId") or data.get("eventName") or ev.get("type")
        rows.append({"event_time":ev.get("time"),"event_name":operation,"region":region,
                     "actor":{"principal_name":who.get("principalName"),"principal_id":who.get("principalId")},
                     "resource":{"name":data.get("resourceName"),"id":data.get("resourceId")},
                     "status":(data.get("response") or {}).get("status")})
    return {"rows":rows,"next":response.next_page}
