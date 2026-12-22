import React,{useEffect,useState} from "react";
import {demoResources,relationships} from "./dependencies.js";
import "./dependencyMap.css";

const glyphs = {
  Compute:"M4 5h16v14H4z M8 9h8v6H8z M9 2v3m6-3v3M9 19v3m6-3v3",
  Subnet:"M4 5h16v5H4z M12 10v5M5 18v-3h14v3M3 18h4v3H3zM17 18h4v3h-4z",
  "Block volume":"M3 7l9-4 9 4-9 4z M3 12l9 4 9-4M3 17l9 4 9-4",
  "Load balancer":"M9 3h6v5H9z M12 8v4M5 16v-4h14v4M2 16h6v5H2zM16 16h6v5h-6z",
  "Network security group":"M12 2l8 4v6q-1 6-8 10-7-4-8-10V6z M8 12l3 3 5-6",
  "Route table":"M4 6h15m-4-4 4 4-4 4M20 18H5m4 4-4-4 4-4",
  VCN:"M2 12h20M12 2a10 10 0 1 0 .01 0M12 2q-9 10 0 20 9-10 0-20",
  "Vault key":"M14 4a5 5 0 1 0 .1 0M11 13l-8 8m3-3 3 3",
  pulse:"M2 12h5l3-8 4 16 3-8h5"
};
function Icon({type}) {
  return <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinejoin="round" strokeLinecap="round" aria-hidden="true"><path d={glyphs[type==="Security list"?"Network security group":type]||glyphs.pulse}/></svg>;
}
function Impact({nodes,selected,choose,details}) {
  const [filter,setFilter]=useState("");
  const node=nodes.find(n=>n.id===selected);
  if(!node) return <p className="od-note">No relationships recorded for this resource in this compartment.</p>;
  const {uses,direct,indirect}=relationships(nodes,node.id);
  const card=(n,central=false)=><button key={n.id} className={"od-node"+(central?" od-center":"")} onClick={()=>central?details():choose(n)} title={central?"View resource details":n.name}>
    <i><Icon type={n.type}/></i><span><strong>{n.name}</strong><small>{n.type}</small></span>
  </button>;
  return <section className="od-card">
    <div className="od-line od-padded"><div><h2>Dependency map</h2><small>Select a connected resource to explore it. Arrows point to the resources that depend on it.</small></div></div>
    <div className="od-map">
      {["left","right"].map((side,i)=>{
        const count=i?direct.length:uses.length;
        return count>0 && count<=6 && <svg key={side} className={"od-branches "+side} style={{height:82*count}} viewBox={"0 0 100 "+82*count} preserveAspectRatio="none" aria-hidden="true">
          {Array.from({length:count},(_,j)=>{
            const from=i?41*count:41+82*j, to=i?41+82*j:41*count;
            return <path key={j} d={`M0 ${from} C50 ${from} 50 ${to} 93 ${to} M85 ${to-5} L95 ${to} L85 ${to+5}`} stroke="#7797ce" strokeWidth="1.7" fill="none"/>;
          })}
        </svg>
      })}
      <div className="od-wing"><label>Depends on · {uses.length}</label>{uses.map(n=>card(n))}{!uses.length&&<small>No recorded dependencies</small>}</div>
      <div><label>Selected resource</label>{card(node,true)}<button className="od-open" onClick={details}>View details &amp; timeline →</button></div>
      <div className="od-wing"><label>Direct dependents · {direct.length}</label>{direct.map(n=>card(n))}{!direct.length&&<small>No recorded dependents</small>}</div>
    </div>
    <div className="od-padded"><div className="od-line"><div><h2>Potential impact · {direct.length+indirect.length} {direct.length+indirect.length===1?"resource":"resources"}</h2><small>{direct.length} direct and {indirect.length} indirect dependents. A relationship alone does not confirm an outage.</small></div>
      <input type="search" value={filter} onChange={e=>setFilter(e.target.value)} placeholder="Filter dependents" aria-label="Filter dependents"/></div>
      {[...direct,...indirect].filter(n=>n.name.toLowerCase().includes(filter.toLowerCase())).map(n=><button key={n.id} className="od-row" onClick={()=>choose(n)}><Icon type={n.type}/><strong>{n.name}</strong><span>{n.type}</span><span>{direct.includes(n)?"Direct":"Indirect"}</span><span>›</span></button>)}
    </div>
  </section>;
}

export default function DependencyMap({api,resource,scope,region,path,demo,choose,details}) {
  const [refresh,retry]=useState(0);
  const [snapshot,setSnapshot]=useState(null);
  const [error,setError]=useState("");
  useEffect(()=>{
    if(demo){setSnapshot({nodes:demoResources()});return;}
    const controller=new AbortController();
    setSnapshot(null);setError("");
    const query=new URLSearchParams({scope:scope||"",region:region||"",path:path||""});
    api("GET","dependencies?"+query,null,controller.signal)
      .then(data=>{if(!controller.signal.aborted)setSnapshot(data)})
      .catch(e=>{if(!controller.signal.aborted)setError(e.message)});
    return ()=>controller.abort();
  },[api,scope,region,path,demo,refresh]);
  return <div className="od">
    {!demo&&<button className="dep-refresh" onClick={()=>retry(v=>v+1)}>Refresh dependencies</button>}
    {error?<p role="alert">{error}</p>:!snapshot?<p role="status">Loading dependencies…</p>:<>
      {snapshot.warnings?.map(message=><p className="od-note" key={message}>{message}</p>)}
      {snapshot.source==="unavailable"?<p>Dependency coverage is unknown. No saved inventory is available for this scope.</p>:
        snapshot.warnings?.length&&!snapshot.nodes.some(n=>n.id===resource.id)?<p>Available inventory does not cover this resource.</p>:
        <Impact key={resource.id} nodes={snapshot.nodes} selected={resource.id} choose={choose} details={details}/>}
      {!demo&&<p className="mute">Inventory in the original compartment only. External references may have limited details.</p>}
    </>}
  </div>;
}
