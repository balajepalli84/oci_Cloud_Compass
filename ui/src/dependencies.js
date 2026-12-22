// Edges point from a consumer to the infrastructure it uses.
export function dependencyIndex(nodes) {
  const byId = new Map(nodes.map(n => [n.id,n]));
  const reverse = new Map();
  for (const n of nodes) for (const parent of n.uses) {
    if (!reverse.has(parent)) reverse.set(parent, new Set());
    reverse.get(parent).add(n.id);
  }
  return {byId,reverse};
}

export function relationships(nodes, id, {byId,reverse}=dependencyIndex(nodes)) {
  const seen = new Set([id]), direct = [], indirect = [], queue = [id];
  for (const current of queue) for (const child of reverse.get(current) || []) {
    if (seen.has(child)) continue;
    seen.add(child);
    queue.push(child);
    (current === id ? direct : indirect).push(byId.get(child));
  }
  const uses = [...new Set(byId.get(id)?.uses || [])].filter(k=>k!==id).map(k=>byId.get(k)).filter(Boolean);
  return {uses,direct,indirect};
}

export function demoResources() {
  const prefix = "prod";
  const rows = [
    ["vcn","commerce-vcn","VCN"],["route","private-routes","Route table","vcn"],
    ["sub","app-private","Subnet","vcn","route","acl"],["acl","app-security","Security list","vcn"],
    ["api","orders-api-01","Compute","sub","disk","nsg"],["api2","orders-api-02","Compute","sub","nsg"],
    ["worker","orders-worker","Compute","sub","nsg"],["web","checkout-lb","Load balancer","api","api2"],
    ["disk","orders-data","Block volume","key"],["key","storage-key","Vault key"],
    ["nsg","orders-nsg","Network security group","vcn"],["batch","reports-batch","Compute","sub"]
  ];
  const nodes=rows.map(([id,name,type,...uses])=>({id,name:prefix+"-"+name,type,uses}));
  return nodes.map(n=>{
    const resource={id:n.id,name:n.name,resource_type:n.type,region:"us-ashburn-1",compartment_path:"/Production/Commerce"};
    const created="2026-11-10T12:22:00Z";
    const changes=[{kind:"change",change_id:"demo-"+n.id,resource,operation:"CREATED",
      changed_at:created,detected_at:created,time_source:"scan",diff:[],audit_events:[]}];
    return {...n,...resource,findings:[],changes,activity:[],openFindings:0,worst:-1,lastChange:created};
  });
}

export function drill(path, node) {
  const index=path.findIndex(item=>item.id===node.id);
  return index===-1 ? [...path,node] : path.slice(0,index+1);
}
