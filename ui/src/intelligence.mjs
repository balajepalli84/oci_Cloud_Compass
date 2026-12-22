// Evidence at event time and present-day relationships have different lifetimes.
export function pathKind(rule) {
  if (["AD-027","AD-036","AD-037","AD-038"].includes(rule)) return "Network";
  if (["AD-001","AD-002","AD-004","AD-006"].includes(rule)) return "Identity";
  return rule==="AD-021" ? "Public storage" : "";
}
export function resourceId(item) {
  return [item.resource_ocid,item.resource_id].find(id=>typeof id==="string" && /^ocid1\.[\w.-]+$/.test(id)) || "";
}
export function incidentKey(x) {
  return JSON.stringify([x.rule,x.event_id||x.request_id,x.event_time,x.resource_id]);
}
export function incidentActor(x) {
  return x.actor?.principal_name || x.actor?.principal_id || "Unknown actor";
}
export function incidentName(x) {
  return x.resource_name || resourceId(x) || x.resource_id || x.event_name || "Unknown resource";
}
export function matchesChange(item,change) {
  return [change,...(change?.audit_events||[])].some(e=>e?.event_id && e.event_id===item.event_id);
}
export function pathsFrom(nodes,root) {
  // Only follow explicit network membership, never transit through a VM into another subnet.
  const reverse=new Map(), byId=new Map(nodes.map(n=>[n.id,n]));
  for(const n of nodes) for(const parent of new Set(n.uses||[])){
    if(!reverse.has(parent))reverse.set(parent,[]);
    reverse.get(parent).push(n);
  }
  const next={"Security list":["Subnet"],"Network security group":["VNIC","Load balancer"],
    Subnet:["VNIC","Compute","Load balancer"],VNIC:["Compute"]};
  const result=[];
  function walk(id,path){
    const children=(reverse.get(id)||[]).filter(n=>next[byId.get(id)?.type]?.includes(n.type));
    const interfaces=new Set(children.filter(n=>n.type==="VNIC").map(n=>n.id));
    if(!children.length && path.length)result.push(path);
    for(const child of children){
      if(child.type==="Compute" && child.uses.some(k=>interfaces.has(k)))continue;
      walk(child.id,[...path,child]);
    }
  }
  walk(root,[]);
  return result;
}
export function incidentPath(x) {
  const kind=pathKind(x.rule), target=incidentName(x);
  if(kind==="Network")return [["Internet","Source range"],[target,"Ingress rule"]];
  if(kind==="Public storage")return [["Anonymous access","Public read"],[target,"Bucket"]];
  if(x.rule==="AD-004" || x.rule==="AD-006")return [[target,"IAM policy"],[x.rule==="AD-004"?"Tenancy management":"Cross-tenancy trust","Grant at event time"]];
  if(x.rule==="AD-001")return [["Added member","Membership change"],[x.subject?.name||target,"Privileged group"]];
  if(x.rule==="AD-002")return [["New credential","Credential change"],[x.subject?.name||target,"Privileged user"]];
  return [];
}
