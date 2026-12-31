import {resourceId, incidentName} from "./intelligence.mjs";

// Keep one inventory observation per control. Its source rules are not separate events.
export function resourceTimeline(groups, active, observed) {
  const points=new Map();
  for(const g of groups){
    if(g!==active && (!active.id || active.id!==g.id))continue;
    const first=g.rows[0];
    if(g.live){
      const at=first.rule?.inventoryAt||observed;
      if(at)points.set(first.key,{group:g,key:first.key,time:Date.parse(at),title:"Inventory read"});
    }
    for(const row of g.rows){
      for(const item of row.events?.length?row.events:row.item?[row.item]:[]){
        if(!item.event_time)continue;
        const key=JSON.stringify([item.rule,item.event_id||item.request_id,item.event_time,item.resource_id]);
        if(!points.has(key))points.set(key,{group:g,key,item,time:Date.parse(item.event_time),title:item.event_name||item.title||"Audit event"});
      }
    }
  }
  return [...points.values()].filter(point=>Number.isFinite(point.time)).sort((a,b)=>a.time-b.time);
}

export function resourceFromPath(id, node, region, names) {
  if (!id || node?.id !== id) return null;
  return {id, name:node.name || id, resource_type:node.type || "Resource", region,
    compartment_id:node.compartment, compartment_path:names.get(node.compartment) || "",
    findings:[], changes:[], activity:[], findingsIncomplete:true, fromPath:true};
}

export function mergePathFindings(resource, result) {
  const rows=result.parts.findings.rows;
  const findings=rows.filter(row=>row.resource_id===resource.id);
  const incomplete=!!result.failures.findings || findings.length!==rows.length;
  return {...resource, findings, findingsIncomplete:incomplete,
    pathStatus:incomplete?"Some findings could not be loaded. Try again.":""};
}

const guides = {
  network: ["Restrict public ingress", "Networking → Security Lists or Network Security Groups",
    "Confirm which clients need access. Record the current rules and keep a separate management connection available.",
    "Add the approved source ranges and required ports first. Test them, then narrow or remove the matching internet-wide rules. Check both IPv4 and IPv6.",
    "Refresh the inventory. Confirm required clients still work and the broad rules are gone. Check other attached lists and groups for equivalent rules."],
  "AD-001": ["Review group membership", "Identity & Security → Domains → Groups",
    "Confirm who was added, whether membership still exists and whether the owner approved it.",
    "Remove unapproved membership or move the user to a narrower group. Preserve required administrative access.",
    "Review effective memberships and confirm the user retains only approved permissions."],
  "AD-002": ["Review a new credential", "Identity & Security → Domains → Users",
    "Match the credential in the audit event with the user's active credentials. Confirm its owner and dependencies.",
    "Revoke an unauthorized credential. For a planned rotation, move dependent services to the replacement before retiring the old credential.",
    "Confirm the old credential is inactive, expected services work and subsequent audit activity is consistent with the change."],
  "AD-004": ["Narrow a policy grant", "Identity & Security → Policies",
    "Find the recorded statement in the current policy. Confirm which group, resources and compartments need access.",
    "Replace broad privileges with the minimum approved verbs, resource types and compartment scope. Keep a recovery administrator available.",
    "Review inherited policies and test the approved tasks with the resource owner."],
  "AD-006": ["Review cross-tenancy access", "Identity & Security → Policies",
    "Check the partner tenancy, approved groups and expiration against the current agreement.",
    "Coordinate with the partner to remove obsolete trust statements or narrow their scope to approved resources.",
    "Confirm the intended sharing still works and review both tenancies' current policies for remaining broad grants."],
  "AD-021": ["Review public bucket access", "Storage → Buckets → Visibility",
    "Confirm the bucket's current visibility and whether anonymous reads are required.",
    "For private data, move approved consumers to authenticated access and set visibility to Private. Keep intentionally public data separate.",
    "Confirm the bucket is private, review any pre-authenticated requests and verify approved consumers can still read the intended objects."]
};

export function guideFor(row) {
  const [title,location,check,fix,verify] = guides[row.item?.rule] || guides.network;
  return {title,location,steps:[check,fix,verify]};
}

// Only current settings on the same control share a proposed change. Audit
// records can describe earlier configurations and must remain separate.
export function reviewGroups(rows) {
  const groups = new Map();
  for (const row of rows) {
    const id = row.live ? row.rule.id : resourceId(row.item);
    const key = JSON.stringify(row.live && id ? ["control",id] : ["record",row.key]);
    if (!groups.has(key)) groups.set(key,{key,id,live:!!row.live,kind:row.kind,
      name:row.live ? row.target : incidentName(row.item),rows:[],guide:guideFor(row)});
    groups.get(key).rows.push(row);
  }
  return [...groups.values()].sort((a,b)=>Number(b.live)-Number(a.live) ||
    b.rows.length-a.rows.length || a.name.localeCompare(b.name) || a.key.localeCompare(b.key));
}

export function preview(group, groups) {
  const current = groups.reduce((n,g)=>n+(g.live?g.rows.length:0),0);
  if (!group.live) return "This is a past event. Check the current setting before deciding whether a change is needed. The event stays in Audit.";
  const count=group.rows.length;
  return "If all listed public rules on this control are restricted, "+count+" of "+current+
    " current paths in this list would no longer match. "+(current-count)+" would remain. Other rules may still allow access.";
}

export function handoff(group,region,scope,observed) {
  const {guide,rows}=group;
  return [guide.title+" — "+group.name,group.id,region,scope,
    group.live?"Inventory • "+(observed||"Time unavailable"):"Audit event • "+(rows[0].item.event_time||"Time unavailable"),
    ...rows.map(r=>r.live?r.source+" • "+r.traffic.join(", "):[r.item.rule,r.item.title,r.item.event_id].filter(Boolean).join(" • ")),
    guide.location,...guide.steps.map((s,i)=>(i+1)+". "+s)].filter(Boolean).join("\n");
}

// A scan discovery establishes a lower bound on recorded history, not creation.
export function lifecycleLabel(a,c) {
  const op=String(c?.operation||a?.operation||a?.event_name||"");
  if(c?.operation==="CREATED"&&c.time_source!=="audit")return "First seen";
  if(/^create/i.test(op))return "Created";
  if(/^update/i.test(op))return "Updated";
  if(/^delete/i.test(op))return "Deleted";
  return c||/^(add|remove|change|modify|attach|detach|move|enable|disable|patch)/i.test(op)?"Changed":"Activity";
}

export function withLifecycle(points,id,activity,changes){
  if(!id)return points;
  const result=points.map(p=>({...p,label:p.item?lifecycleLabel(p.item):"Inventory"}));
  const events=new Map(result.filter(p=>p.item?.event_id).map(p=>[p.item.event_id,p]));
  const linked=new Set();
  const valid=changes.filter(c=>c.resource?.id===id&&!c.suppressed);
  function add(a,c){
    const time=Date.parse(a?.event_time||c?.changed_at);
    if(!Number.isFinite(time))return;
    const found=a?.event_id&&events.get(a.event_id);
    const point=found||{key:JSON.stringify(["history",a?.event_id,c?.change_id,time,a?.event_name,a?.request_id]),
      time,title:a?.event_name||a?.operation||c?.operation||"Configuration change",history:true};
    if(!found)result.push(point);
    Object.assign(point,{a,c,label:lifecycleLabel(a,c)});
    if(c)linked.add(c.change_id);
  }
  for(const a of activity){
    if((a.resource?.id||a.resource_id)!==id||a.ignored)continue;
    const c=valid.find(change=>change.audit_events?.some(e=>
      (a.event_id&&a.event_id===e.event_id)||(a.request_id&&a.request_id===e.request_id)));
    add(a,c);
  }
  for(const c of valid)if(!linked.has(c.change_id))add(null,c);
  return result.sort((a,b)=>a.time-b.time);
}

export function lifecycleEvents(points,id,activity,changes,createdAt){
  const events=withLifecycle(points.filter(p=>p.item),id,activity,changes);
  const source=changes.find(c=>c.resource?.id===id&&!c.suppressed&&c.resource_created_at);
  const time=Date.parse(createdAt||source?.resource_created_at);
  if(Number.isFinite(time)&&!events.some(p=>p.label==="Created"&&Math.abs(p.time-time)<60000)){
    events.push({history:true,metadata:true,time,key:"created-"+time,title:"Resource creation timestamp",label:"Created"});
  }
  return events.sort((a,b)=>a.time-b.time);
}

export function reviewDiff(change,activity){
  const ignored=new Set(activity?.ignoredMatches||[]);
  const show=value=>value===undefined?"Unavailable":typeof value==="string"?value:JSON.stringify(value);
  return (change?.diff||activity?.audit_diff||[]).filter(d=>d&&typeof d.path==="string"&&!ignored.has(d.path.replace(/\[\]$/,""))).map(d=>{
    const hidden=/secret|password|credential|private.?key|token|user.?data|metadata|statement|auth.?key|certificate|connection.?string/i.test(d.path);
    const display=v=>hidden?"Hidden":v&&typeof v==="object"?"Structured value":show(v);
    return {path:d.path,op:d.op||"Changed",before:d.op==="added"?"—":display(d.before),after:d.op==="removed"?"—":display(d.after)};
  });
}

export function evidenceState(point,current,history){
  if(point?.metadata)return "Resource metadata";
  if(point?.item||point?.a?.source?.includes("audit"))return "Audit recorded";
  if(point?.c)return "Configuration change";
  if(point?.a)return "Activity recorded";
  if(current.item)return "Audit recorded";
  if(history?.error)return "Partial evidence";
  return current.live?"Configuration observed":"Unknown";
}
