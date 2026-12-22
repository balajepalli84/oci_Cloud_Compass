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
export function pathIndex(nodes) {
  // Only follow explicit network membership, never transit through a VM into another subnet.
  const reverse=new Map(), byId=new Map(nodes.map(n=>[n.id,n]));
  for(const n of nodes) for(const parent of new Set(n.uses||[])){
    if(!reverse.has(parent))reverse.set(parent,[]);
    reverse.get(parent).push(n);
  }
  const next={"Security list":["Subnet"],"Network security group":["VNIC","Load balancer"],
    Subnet:["VNIC","Compute","Load balancer"],VNIC:["Compute"]};
  return root=>{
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
  };
}
export function pathsFrom(nodes,root){return pathIndex(nodes)(root)}
export function incidentPath(x) {
  const kind=pathKind(x.rule), target=incidentName(x);
  if(kind==="Network")return [["Internet","Source range"],[target,"Ingress rule"]];
  if(kind==="Public storage")return [["Anonymous access","Public read"],[target,"Bucket"]];
  if(x.rule==="AD-004" || x.rule==="AD-006")return [[target,"IAM policy"],[x.rule==="AD-004"?"Tenancy management":"Cross-tenancy trust","Grant at event time"]];
  if(x.rule==="AD-001")return [["Added member","Membership change"],[x.subject?.name||target,"Privileged group"]];
  if(x.rule==="AD-002")return [["New credential","Credential change"],[x.subject?.name||target,"Privileged user"]];
  return [];
}

export function publicPaths(nodes,resource){
  const walk=pathIndex(nodes), byId=new Map(nodes.map(n=>[n.id,n])), out=[];
  for(const rule of nodes){
    if(!rule.publicIngress?.length)continue;
    const vcn=rule.uses.map(k=>byId.get(k)).find(n=>n?.type==="VCN");
    const all=walk(rule.id);
    const routes=all.filter(row=>!resource||[rule,vcn,...row].some(n=>n?.id===resource.id));
    if(resource&&!routes.length&&rule.id!==resource.id&&vcn?.id!==resource.id)continue;
    for(const source of new Set(rule.publicIngress.map(r=>r.source))){
      const traffic=rule.publicIngress.filter(r=>r.source===source).map(r=>r.traffic);
      out.push({key:JSON.stringify([rule.id,source]),source,traffic,rule,vcn,routes,
        target:rule.name,kind:"Network",live:true});
    }
  }
  return out.sort((a,b)=>b.routes.length-a.routes.length);
}

export function auditPaths(rows,nodes,resource){
  const walk=pathIndex(nodes), byId=new Map(nodes.map(n=>[n.id,n]));
  return rows.filter(x=>pathKind(x.rule)).flatMap(item=>{
    const id=resourceId(item),kind=pathKind(item.rule),rule=byId.get(id);
    const vcn=rule?.uses.map(k=>byId.get(k)).find(n=>n?.type==="VCN");
    const routes=kind==="Network"?walk(id).filter(row=>!resource||resource.id===id||resource.id===vcn?.id||row.some(n=>n.id===resource.id)):[];
    if(resource&&resource.id!==id&&resource.id!==vcn?.id&&!routes.length)return [];
    const [start,end]=incidentPath(item);
    return [{key:incidentKey(item),item,source:start[0],target:end[0],rule,vcn,routes,kind,labels:[start[1],end[1]],
      traffic:item.evidence?.filter(s=>typeof s==="string")||[]}];
  });
}

export function descendants(scopes,root){
  const children=new Map();
  for(const s of scopes){
    if(!children.has(s.parent))children.set(s.parent,[]);
    children.get(s.parent).push(s.id);
  }
  const seen=new Set([root]);
  for(const id of seen)for(const child of children.get(id)||[])seen.add(child);
  return seen;
}
export function mergeNodes(index,rows){
  for(const n of rows){
    const old=index.get(n.id);
    if(!old){index.set(n.id,n);continue}
    const real=n.type==="Referenced resource"?old:n;
    index.set(n.id,{...real,uses:[...new Set([...old.uses,...n.uses])]});
  }
  return [...index.values()];
}
export function combinePaths(live,history){
  const active=new Map(),result=[];
  for(const x of live){
    const row={...x,events:[]};
    active.set(JSON.stringify([x.rule.id,x.source]),row);
    result.push(row);
  }
  const older=new Map();
  for(const x of history){
    const id=resourceId(x.item);
    const source=x.traffic.map(v=>v.split(" ")[0]);
    const related=["0.0.0.0/0","::/0"].filter(s=>source.includes(s))
      .map(s=>active.get(JSON.stringify([id,s]))).filter(Boolean);
    if(related.length){for(const row of related)row.events.push(x.item);continue}
    const k=id?JSON.stringify([x.item.region,id,x.item.rule]):x.key;
    if(!older.has(k)){
      const row={...x,events:[]};
      older.set(k,row);result.push(row);
    }
    older.get(k).events.push(x.item);
  }
  return result;
}
export function resourceTypes(x){
  const fallback=({"AD-001":"Group","AD-002":"User","AD-004":"Policy","AD-006":"Policy","AD-021":"Bucket"})[x.item?.rule];
  const network=resourceId(x.item||{}).startsWith("ocid1.networksecuritygroup.")?"Network security group":
    resourceId(x.item||{}).startsWith("ocid1.securitylist.")?"Security list":x.kind;
  return [x.rule?.type||fallback||network,x.vcn?.type,...x.routes.flat().map(n=>n.type)].filter(Boolean);
}
export function probes(traffic){
  const list=[];
  for(const t of traffic){
    const match=/^(TCP|UDP) (\d+)(?:–(\d+))?$/.exec(t);
    if(t==="All protocols"){list.push("TCP 443");continue}
    if(!match)continue;
    const [,proto,a,b]=match;
    const lo=Math.max(1,+a),hi=+(b||a);
    if(lo<=hi)list.push(proto+" "+(lo<=443&&hi>=443?443:lo));
  }
  return [...new Set(list)];
}

export function filterChoices(options,query){
  const terms=query.trim().toLowerCase().split(/\s+/);
  return options.filter(({label,value})=>{
    const haystack=(label+" "+value).toLowerCase();
    return terms.every(term=>haystack.includes(term));
  });
}
