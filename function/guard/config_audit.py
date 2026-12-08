"""Find resource-specific Audit evidence for configuration differences a scan observed."""
import json
import re
from datetime import timedelta

import oci

from .activity import identity_values
from .changes import _compact, parse_ts
from .events import parse_entry


OPS = {
    "iam_policy": {"CHANGED": {"UpdatePolicy"}, "CREATED": {"CreatePolicy"}},
    "iam_group": {"CHANGED": {"AddUserToGroup", "RemoveUserFromGroup", "PatchGroup", "UpdateGroup"},
                  "CREATED": {"CreateGroup"}},
    "vcn": {"CHANGED": {"UpdateVcn"}},
    "subnet": {"CHANGED": {"UpdateSubnet"}, "CREATED": {"CreateSubnet"}},
    "vault": {"CHANGED": {"UpdateVault"}},
    "vault_secret": {"DELETED": {"ScheduleSecretDeletion"}},
    "autonomous_database": {"CHANGED": {"FreeAutonomousDatabaseStopped", "StopAutonomousDatabase",
                                        "StartAutonomousDatabase", "UpdateAutonomousDatabase"}},
}


def lookup(ctx, row, start, end):
    resource = row["resource"]
    kind, op = resource["resource_type"], row["operation"]
    names = OPS.get(kind, {}).get(op, set())
    rid = resource["id"]
    diffs = row.get("diff") or []
    rename = None
    if kind == "compute_instance" and diffs and all(d["path"] in ("subnet_names[]", "vnics[]") for d in diffs):
        vnics = [d.get("after") for d in diffs if d["path"] == "vnics[]" and isinstance(d.get("after"), dict)]
        prior = [d.get("before") for d in diffs if d["path"] == "vnics[]" and isinstance(d.get("before"), dict)]
        if len(vnics) == len(prior) == 1 and {k:v for k,v in vnics[0].items() if k!="subnet_name"} == {k:v for k,v in prior[0].items() if k!="subnet_name"}:
            rid, rename = vnics[0]["subnet_id"], (prior[0]["subnet_name"], vnics[0]["subnet_name"])
            names = {"UpdateSubnet"}
    if not names or not re.fullmatch(r"ocid1\.[a-zA-Z0-9._-]+", rid):
        return None
    terms = ["data.resourceId = '%s'" % rid]
    if kind in ("iam_group", "iam_policy"):
        terms.extend("data.eventName = '%s'" % n for n in names)
        if kind == "iam_group":
            terms.extend("data.additionalDetails.eventId = 'admin.group.%s.success'" % verb
                         for verb in (("create",) if op == "CREATED" else ("update","modify","add_member","remove_member")))
    compartment = resource["compartment_id"]
    if rename:
        subnet = ctx.client(oci.core.VirtualNetworkClient, resource["region"]).get_subnet(rid).data
        compartment = subnet.compartment_id
    query = 'search "%s/_Audit" | where ' % compartment + " or ".join(terms)
    req = oci.loggingsearch.models.SearchLogsDetails(search_query=query, time_start=max(start, end-timedelta(days=7)), time_end=end)
    client = ctx.client(oci.loggingsearch.LogSearchClient, resource["region"], timeout=(3, 20))
    page = None
    matches = []
    contextual = []
    unnamed_schedules = []
    while True:
        resp = client.search_logs(req, limit=1000, **({"page":page} if page else {}))
        for item in resp.data.results:
            raw = item.data.get("logContent") or {}
            d = raw.get("data") or {}
            ev = parse_entry(raw)
            if not ev or not ev.get("event_id"):
                continue
            identity, before, after = identity_values(ev["details"])
            direct = rid in [ev["resource_id"], identity.get("adminResourceId"), (before or {}).get("ocid"), (after or {}).get("ocid")]
            if not direct and rid not in re.split(r"[/,?#=&]", ev.get("path") or "") and rid != (d.get("additionalDetails") or {}).get("groupId"):
                continue
            name = ev["event_name"]
            domain = str(identity.get("eventId") or "")
            group_change = kind=="iam_group" and domain.startswith("admin.group.") and domain.endswith(".success") and ((".create." in domain) == (op=="CREATED")) and ".delete." not in domain
            automatic = name=="FreeAutonomousDatabaseStopped" and str(raw.get("type","")).lower()=="com.oraclecloud.databaseservice.freeautonomousdatabasestopped" and any(x.get("after")=="STOPPED" for x in diffs)
            if name not in names and not group_change or not (str(ev.get("status")).startswith("2") or (automatic or group_change) and ev["status"] is None):
                continue
            state = d.get("stateChange") or {}
            prev, curr = state.get("previous") or {}, state.get("current") or {}
            if rename and (prev.get("displayName"), curr.get("displayName")) != rename:
                continue
            if not rename and kind in ("vcn","subnet","vault") and op=="CHANGED":
                def field(doc, path):
                    if path=="name": return doc.get("displayName")
                    keys=path.split(".")
                    val=doc.get("definedTags",{}) if keys[0]=="defined_tags" else {}
                    for key in keys[1:]: val=val.get(key) if isinstance(val,dict) else None
                    return val
                if not any(field(prev,x["path"])!=field(curr,x["path"]) and field(curr,x["path"])==x.get("after")
                           for x in diffs if x["path"]=="name" or x["path"].startswith("defined_tags.")):
                    if kind=="vault" and not prev and not curr and (ev["actor"].get("principal_name") or ev["actor"].get("principal_id")):
                        contextual.append(ev)
                    continue
            actor=ev["actor"]
            actor["principal_name"]=actor.get("principal_name") or identity.get("actorName")
            actor["principal_id"]=actor.get("principal_id") or identity.get("actorId")
            if automatic and not any((actor["principal_id"],actor["principal_name"])):
                actor["principal_name"]="OCI Autonomous Database service"
            if actor["principal_name"] or actor["principal_id"]:
                matches.append(ev)
            elif kind == "vault_secret":
                unnamed_schedules.append(ev)
        page=resp.next_page
        if not page: break
    vault_context = not matches and len(contextual)==1
    if vault_context:
        matches = contextual
    if not matches and unnamed_schedules:
        event = unnamed_schedules[-1]
        return {"actor":{"context":"scheduled deletion","display_label":"OCI Audit omitted the caller"},
                "time_source":"scan","changed_at":row["detected_at"],"audit_events":[_compact(event)]}
    if not matches: return None
    matches.sort(key=lambda ev:ev["event_time"])
    chosen=matches[-1]
    actor=dict(chosen["actor"])
    labels=list(dict.fromkeys(e["actor"].get("principal_name") or e["actor"]["principal_id"] for e in matches))
    if len(labels)>1:
        actor={"principal_name":", ".join(labels), "contributors":labels}
    if kind=="vault_secret": actor["context"]="scheduled deletion"
    if rename: actor["context"]="renamed linked subnet"
    if vault_context: actor["context"]="updated vault; Audit omitted field details"
    return {"actor":actor,"changed_at":row["detected_at"] if kind=="vault_secret" or vault_context else chosen["event_time"],
            "time_source":"scan" if kind=="vault_secret" or vault_context else "audit","audit_events":[_compact(e) for e in matches[-12:]]}
