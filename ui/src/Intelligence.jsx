import React,{useState,useEffect,useMemo} from "react";
import {publicPaths,auditPaths,incidentActor,resourceId,pathKind} from "./intelligence.mjs";
import "./intelligence.css";

const bookmarks=new Set();
const stamp=s=>s&&Number.isFinite(Date.parse(s))?new Date(s).toLocaleString():"Time unavailable";
const glyphs={
  globe:"M2 12h20M12 2a10 10 0 1 0 .01 0M12 2q-9 10 0 20 9-10 0-20",
  shield:"M12 2l9 4v6q0 6-9 10-9-4-9-10V6z M12 7v5m0 4v.2",
  subnet:"M5 3h14v6H5z M12 9v5M5 18v-4h14v4M2 18h6v4H2zM16 18h6v4h-6z",
  compute:"M4 4h16v16H4z M8 8h8v8H8z M9 1v3m6-3v3M9 20v3m6-3v3M1 9h3m-3 6h3M20 9h3m-3 6h3",
  nic:"M2 5h20v14H2z M6 9h1m3 0h1m3 0h1m-9 5h12",
  person:"M12 3a4 4 0 1 0 .01 0M4 21v-2a8 6 0 0 1 16 0v2z",
  bucket:"M4 5a8 3 0 1 0 16 0 8 3 0 1 0-16 0l2 14q6 5 12 0l2-14",
  key:"M14 4a5 5 0 1 0 .1 0M11 13l-8 8m3-3 3 3",
  balancer:"M9 2h6v6H9z M12 8v4M5 16v-4h14v4M2 16h6v5H2zM16 16h6v5h-6z"
};
function Icon({name}){return <svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeLinecap="round" strokeLinejoin="round" strokeWidth="1.65" aria-hidden="true"><path d={glyphs[name]}/></svg>}
function Connector({label}){
  return <div className="ap-wire"><svg width="16" height="100%" viewBox="0 0 16 32" preserveAspectRatio="none" aria-hidden="true"><path d="M8 0V30M3 24l5 6 5-6" stroke="currentColor" strokeWidth="1.6" fill="none"/></svg>{label&&<span>{label}</span>}</div>
}
function Node({name,type,id,icon,tone,inspect}){
  return <button className={"ap-node ap-"+tone} title={name} onClick={()=>inspect({name,type,id})}>
    <i><Icon name={icon}/></i><span><small>{type}</small><b>{name}</b></span>
  </button>
}
function Diagram({entry:x,region,openResource,save}){
  const [node,inspect]=useState(null),[page,turn]=useState(0);
  const [saved,mark]=useState(bookmarks.has(x.key));
  const item=x.item, net=x.kind==="Network",identity=x.kind==="Identity";
  const groupSize=3, rows=x.routes.slice(page*groupSize,(page+1)*groupSize);
  const more=x.routes.length>groupSize;
  const title=item?.title;
  const traffic=x.live?x.traffic.join(" · "):item.event_name||item.rule;
  const targetId=x.live?x.rule.id:resourceId(item);
  const policy=["AD-004","AD-006"].includes(item?.rule);
  const ingress=net&&x.traffic.length?x.traffic.slice(0,3).join(" · ")+(x.traffic.length>3?" +"+(x.traffic.length-3)+" more":""):traffic;
  const origin=x.live?"Internet · "+x.source:x.source;
  return <section className="ap-visual">
    <div className="ap-top"><div><strong>{x.live?"Public ingress":title}</strong><small>{x.live?"Current configuration":"Audit · "+stamp(item.event_time)} · {x.kind}</small></div>
    <button className="ap-save" onClick={()=>{if(saved)bookmarks.delete(x.key);else bookmarks.add(x.key);mark(!saved);save()}}>{saved?"★ Saved":"☆ Save"}</button></div>
    <div className="ap-canvas">
      <Node icon={identity?(policy?"shield":"person"):"globe"} tone="red" type={x.live?"Public source":x.labels[0]} id={policy?targetId:null} name={origin} inspect={inspect}/>
      <Connector label={ingress}/>
      <section className="ap-zone">
        <div className="ap-cap"><span>{identity?"Identity & access":"OCI region"} · {region||"Unspecified"}</span>
        {x.vcn&&<button onClick={()=>inspect(x.vcn)}>VCN · {x.vcn.name}</button>}</div>
        <Node icon={identity?"key":net?"shield":"bucket"} tone="amber" name={x.target} type={x.rule?.type||x.labels?.[1]||title} id={policy?null:targetId} inspect={inspect}/>
        {rows.length>0?<><Connector label={x.live?"Attached resources":"Current inventory"}/>
        <div className="ap-branches" style={{"--count":rows.length}}>
          {rows.map((route,i)=><div className="ap-branch" key={i}>
            {route.map((n,k)=><React.Fragment key={n.id}>
              {k>0&&<Connector/>}
              <Node {...n} inspect={inspect} tone={n.type==="Subnet"?"blue":n.type==="VNIC"?"teal":"purple"}
                icon={({Subnet:"subnet",VNIC:"nic","Load balancer":"balancer"})[n.type]||"compute"}/>
            </React.Fragment>)}
          </div>)}
        </div>
        {more&&<div className="ap-pages"><button disabled={!page} onClick={()=>turn(page-1)}>← Previous</button>
          {page*groupSize+1}–{page*groupSize+rows.length} of {x.routes.length} branches
          <button disabled={(page+1)*groupSize>=x.routes.length} onClick={()=>turn(page+1)}>Next →</button></div>}
        </>:net&&<div className="ap-stop">No further attachments verified in this view</div>}
      </section>
      {node&&<div className="ap-inspect"><div><small>{node.type}</small><strong>{node.name}</strong>{node.id&&<small>{node.id}</small>}</div>
        {openResource&&node.id&&<button onClick={()=>openResource(node.id)}>Open resource →</button>}
        <button aria-label="Close resource details" onClick={()=>inspect(null)}>×</button></div>}
    </div>
    <div className="ap-foot"><b>Potential path</b> · {net?"Membership alone cannot establish reachability. Verify routes, public addresses, host controls and listeners.":"Access was recorded at event time. Current effective privileges and actual use are unverified."}
      <details><summary>Evidence &amp; verification</summary>
        {item&&<><p>{item.reason||item.title}</p><small>{item.rule} · {incidentActor(item)} · {item.event_id}</small></>}
        {x.traffic.map((v,i)=><div key={i}>{v}</div>)}
        {item?.review?.map((step,i)=><p key={i}>{step}</p>)}
        {x.live&&<p>Internet-wide source ranges only. This view covers one compartment. Cross-compartment attachments may be missing.</p>}
      </details>
    </div>
  </section>;
}

function useRead(api,url){
  const [value,set]=useState({});
  useEffect(()=>{
    if(!url)return;
    const controller=new AbortController();
    api("GET",url,null,controller.signal).then(data=>{if(!controller.signal.aborted)set({url,data})})
      .catch(e=>{if(!controller.signal.aborted)set({url,error:e.message})});
    return ()=>controller.abort();
  },[api,url]);
  return !url?{}:url===value.url?value:{loading:true};
}
function Panel({api,admin,resource,scope,path,region,openResource,search=""}){
  const [selected,choose]=useState(""),[query,filter]=useState(""),[mode,switchTo]=useState("Auto");
  const [place,setPlace]=useState(null),[rev,refresh]=useState(0),[,update]=useState(0);
  const [audit,setAudit]=useState({items:[],loading:true}),[request,load]=useState({});
  const scopes=useRead(api,admin&&!resource?"dependencies?exposure=scopes&refresh="+rev:null);
  useEffect(()=>{
    const controller=new AbortController();
    setAudit(p=>({...p,loading:true,error:null}));
    api("GET","audit-detections"+(request.next?"?next="+encodeURIComponent(request.next):""),null,controller.signal).then(data=>{
      if(controller.signal.aborted)return;
      setAudit(p=>({items:[...(request.next?p.items:[]),...data.items],next:data.next}));
    }).catch(e=>{if(!controller.signal.aborted)setAudit(p=>({...p,error:e.message,loading:false}))});
    return ()=>controller.abort();
  },[api,request]);
  const options=scopes.data;
  const first=resource?null:audit.items.find(x=>pathKind(x.rule)==="Network"&&options?.regions.includes(x.region)&&options.scopes.some(c=>c.id===x.compartment_id));
  const area=region||place?.region||first?.region||options?.home;
  const compartment=scope||place?.scope||first?.compartment_id||options?.root;
  const graph=useRead(api,admin&&area&&(compartment||path)&&(resource||place||!audit.loading||!!audit.items.length)?
    "dependencies?"+new URLSearchParams({region:area,scope:compartment||"",path:path||"",exposure:"1",refresh:rev}):null);
  const nodes=graph.data?.nodes||[];
  const live=useMemo(()=>publicPaths(nodes,resource),[graph.data,resource]);
  const history=useMemo(()=>auditPaths(audit.items,nodes,resource),[audit.items,graph.data,resource]);
  const all=[...live,...history];
  const view=mode==="Auto"?(live.length||admin&&!history.length?"Live":"Audit"):mode;
  const rows=(view==="Live"?live:view==="Saved"?all.filter(x=>bookmarks.has(x.key)):history)
    .filter(x=>[query,search].every(q=>!q||[x.kind,x.target,x.source,...x.traffic,x.item?.title,x.item?.region,x.item?.compartment_id,x.item?.resource_id,x.item&&incidentActor(x.item),...x.routes.flat().map(n=>n.name)].join(" ").toLowerCase().includes(q.toLowerCase().trim())));
  const current=rows.find(x=>x.key===selected)||rows[0];
  function setMode(m){switchTo(m);choose("");filter("")}
  function move(value){setPlace({region:area,scope:compartment,...value});setMode("Live")}
  const ready=graph.loading||scopes.loading||audit.loading;
  return <section className="ap">
    <div className="ap-heading"><div><h2>Attack paths</h2><small>Select a path to explore its resources. Click a node for details.</small></div>
    <button className="ap-save" onClick={()=>{refresh(v=>v+1);load({});choose("")}}>↻ Refresh</button></div>
    <div className="ap-bar">
      {admin&&<button aria-pressed={view==="Live"} onClick={()=>setMode("Live")}>Live ingress · {live.length}</button>}
      <button aria-pressed={view==="Audit"} onClick={()=>setMode("Audit")}>Audit paths · {history.length}</button>
      <button aria-pressed={view==="Saved"} onClick={()=>setMode("Saved")}>Saved · {all.filter(x=>bookmarks.has(x.key)).length}</button>
    </div>
    {options&&<div className="ap-tools"><strong>Live inventory</strong>
      <select aria-label="Live region" value={area} onChange={e=>move({region:e.target.value})}>{options.regions.map(r=><option key={r}>{r}</option>)}</select>
      <select aria-label="Live compartment" value={compartment} onChange={e=>move({scope:e.target.value})}>{options.scopes.map(c=><option key={c.id} value={c.id}>{c.path||"Root"}</option>)}</select>
    </div>}
    {view==="Audit"&&<small>{resource?"Related Audit events":"Audit events across all regions and compartments"} · {audit.items.length} detections loaded{audit.next?" · Partial history":""}. Attachments reflect the selected inventory scope only.</small>}
    {admin&&mode==="Auto"&&graph.data&&!live.length&&history.length>0&&<small>No matching live ingress in this scope. Showing historical paths.</small>}
    {graph.loading&&<small role="status">Reading live network configuration…</small>}
    {[audit.error,graph.error,scopes.error,...(graph.data?.warnings||[])].filter(Boolean).map((v,i)=><p className="ap-warn" key={i}>{v}</p>)}
    <div className="ap-layout">
      <aside><input type="search" aria-label="Filter attack paths" placeholder="Filter paths…" value={query} onChange={e=>filter(e.target.value)}/>
        <div className="ap-list">{rows.map(x=><button key={x.key} aria-pressed={current===x} onClick={()=>{choose(x.key);switchTo(view)}}>
          <small>{x.live?x.rule.type+" · "+(x.source.includes(":")?"IPv6":"IPv4"):x.kind+" · "+x.item.severity}</small><b>{x.target}</b>
          <span>{x.live?x.traffic.join(" · "):x.item.title}</span>
          <small>{x.live?x.routes.length+" "+(x.routes.length===1?"branch":"branches"):stamp(x.item.event_time)}</small>
        </button>)}</div>
        {audit.next&&view!=="Live"&&<button disabled={audit.loading} onClick={()=>load({next:audit.next})}>Load more Audit events</button>}
      </aside>
      {current?<Diagram key={current.key+String(graph.data?.at)} entry={current} region={current.item?.region||area} openResource={openResource} save={()=>update(n=>n+1)}/>:
      <div className="ap-empty">{ready?"Loading path evidence…":view==="Saved"?"No saved paths in this scope. Saves last until reload.":query||search?"No paths match these filters.":view==="Live"?"No public ingress paths found in the available scope. Check other compartments or Audit paths.":"No matching paths in loaded Audit events. This does not establish absence of exposure."}
      {view==="Audit"&&admin&&<button onClick={()=>setMode("Live")}>Inspect live ingress →</button>}</div>}
    </div>
    <small>{graph.data&&"Inventory read "+stamp(graph.data.at)+" · "}Saved paths last until reload. Only loaded matches are shown.</small>
  </section>
}
export class AttackPaths extends React.Component {
  state={failed:false};
  static getDerivedStateFromError(){return {failed:true}}
  render(){return this.state.failed?<p role="alert">Attack paths unavailable. Refresh to retry.</p>:<Panel {...this.props}/>}
}
