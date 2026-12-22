import React,{useState,useEffect,useMemo} from "react";
import {pathKind,resourceId,incidentKey,incidentActor,incidentName,matchesChange,pathsFrom,incidentPath} from "./intelligence.mjs";
import "./intelligence.css";

const bookmarks=new Set();
const stamp=s=>s && Number.isFinite(Date.parse(s))?new Date(s).toLocaleString():"Time unavailable";
const text=value=>typeof value==="string"?value:JSON.stringify(value);
function Level({item}) {
  return <span className="ci-level" data-risk={item.severity}>{item.severity||"Unclassified"}</span>;
}
function useGraph(api,region,scope,path,enabled) {
  const [state,set]=useState({});
  const [rev,retry]=useState(0);
  const key=JSON.stringify([region,scope,path,rev]);
  useEffect(()=>{
    if(!enabled||!region||!(scope||path))return;
    const controller=new AbortController();
    const query=new URLSearchParams({region,scope:scope||"",path:path||""});
    api("GET","dependencies?"+query,null,controller.signal).then(data=>{
      if(!controller.signal.aborted)set({key,data});
    }).catch(e=>{if(!controller.signal.aborted)set({key,error:e.message})});
    return ()=>controller.abort();
  },[api,enabled,key]);
  if(!enabled)return {};
  if(!region||!(scope||path))return {error:"No region or compartment recorded for this event."};
  return {...(state.key===key?state:{loading:true}),retry:()=>retry(v=>v+1)};
}
function Coverage({graph}) {
  return <>
    {graph.loading&&<p role="status">Reading compartment relationships…</p>}
    {graph.error&&<p role="alert">{graph.error} {graph.retry&&<button onClick={graph.retry}>Retry</button>}</p>}
    {graph.data&&<small>{graph.data.source==="saved"?"Saved inventory":graph.data.source==="unavailable"?"Inventory unavailable":"Current compartment inventory"} · {stamp(graph.data.at)} {graph.retry&&<button onClick={graph.retry}>Refresh relationships</button>}</small>}
    {graph.data?.warnings?.map((w,i)=><p className="ci-note" key={i}>{w}</p>)}
  </>;
}
function Detail({item:x,api,admin,graph:provided,resource,openResource,save,saved,back}) {
  const kind=pathKind(x.rule),rid=resourceId(x);
  const [index,setIndex]=useState(0),[selected,select]=useState(0);
  const local=useGraph(api,x.region,x.compartment_id,null,!provided&&admin&&!!rid&&kind==="Network");
  const graph=provided||local;
  const routes=useMemo(()=>kind==="Network"?pathsFrom(graph.data?.nodes||[],rid)
    .filter(row=>!resource||resource.id===rid||row.some(n=>n.id===resource.id)):[],[graph.data,rid,resource,kind]);
  const route=routes[index]||routes[0]||[];
  const nodes=[...incidentPath(x),...route.map(n=>[n.name,n.type])];
  const pos=selected<nodes.length?selected:0;
  return <section className="ci-detail">
    <div className="ci-line">{back&&<button onClick={back}>← Back to results</button>}<Level item={x}/><button onClick={save}>{saved?"★ Saved for review":"☆ Save for review"}</button></div>
    <h3>{x.title}</h3>
    <small>{x.rule} · {stamp(x.event_time)} · {x.region||"Region unavailable"} · {incidentActor(x)}</small>
    <p>{x.reason||x.event_name}</p>
    {kind&&<>
      <div className="ci-line"><strong>{kind} · Potential attack path</strong>
      {routes.length>1&&<select aria-label="Related resource" value={routes[index]?index:0} onChange={e=>{setIndex(+e.target.value);select(0)}}>
        {routes.map((path,i)=><option key={i} value={i}>{i+1} · {path.map(n=>n.name).join(" → ")}</option>)}
      </select>}</div>
      <div className="ci-map">{nodes.map(([name,label],i)=><React.Fragment key={i}>
        {i>0&&<button className="ci-edge" onClick={()=>select(i)} aria-label={"Inspect connection to "+name}>{i===1?"Audit":"Inventory"}<br/>→</button>}
        <button className="ci-node" aria-pressed={pos===i} onClick={()=>select(i)}><b>{name}</b><small>{label}</small></button>
      </React.Fragment>)}</div>
      <div className="ci-note">{pos<2?<><b>Audit evidence · {x.event_name}</b> · {x.title}</>:<><b>Inventory relationship</b> · {nodes[pos][0]} references {nodes[pos-1][0]}. This attachment may have changed since the event.</>}</div>
      <small>{kind==="Network"?"A recorded ingress rule does not establish current reachability. Verify public addresses, routes, firewalls and listeners.":"The change was observed at event time. Current effective access and actual use are unverified."}</small>
      {kind==="Network"&&<>
        {!provided&&<Coverage graph={graph}/>}
        {!rid&&<p>Resource OCID unavailable for correlation.</p>}
        {graph.data&&!routes.length&&<p>No downstream network membership found in the available compartment inventory. Coverage may be partial.</p>}
      </>}
    </>}
    <h4>Change evidence</h4>
    <p>{x.event_name} · {incidentName(x)}</p>
    {x.evidence?.length>0&&<ul>{x.evidence.map((line,i)=><li key={i}>{text(line)}</li>)}</ul>}
    {x.review?.length>0&&<><h4>Recommended checks</h4><ol>{x.review.map((s,i)=><li key={i}>{text(s)}</li>)}</ol></>}
    <small>Audit event · {x.event_id||"Identifier unavailable"}</small>
    {openResource&&[...new Set([rid,...route.map(n=>n.id)])].filter(Boolean).map(id=><button key={id} className="ci-link" onClick={()=>openResource(id)}>Open {id===rid?incidentName(x):route.find(n=>n.id===id).name} →</button>)}
  </section>;
}

function Panel({api,admin,overview,resource,scope,path,region,change,openResource,search=""}) {
  const [page,setPage]=useState({rows:[],busy:true});
  const [request,load]=useState({}),[selected,choose]=useState(null);
  const [mode,modeSet]=useState(resource?"Paths":"Changes");
  const [risk,setRisk]=useState(""),[query,setQuery]=useState(""),[area,setArea]=useState("");
  const [hours,limit]=useState(0),[,redraw]=useState(0);
  const graph=useGraph(api,region,scope,path,admin&&!!resource);
  const days=useMemo(()=>[...new Set([change,...(change?.audit_events||[])].map(e=>e?.event_time||e?.changed_at)
    .filter(d=>d&&Number.isFinite(Date.parse(d))).map(d=>new Date(d).toISOString().slice(0,10)))],[change]);
  useEffect(()=>{
    const controller=new AbortController();
    setPage(p=>({...p,busy:true,error:null}));
    async function fetchPage(){
      const get=q=>api("GET","audit-detections"+q,null,controller.signal);
      if(change&&days.length){
        const rows=[];
        for(const day of days)rows.push(...(await get("?day="+day)).items);
        return {items:rows};
      }
      return get(request.next?"?next="+encodeURIComponent(request.next):"");
    }
    fetchPage().then(data=>{
      if(controller.signal.aborted)return;
      if(!Array.isArray(data.items))throw Error("Invalid detection response.");
      setPage(prev=>{
        const rows=[...(request.next?prev.rows:[]),...data.items].filter(x=>x?.rule);
        return {rows:[...new Map(rows.map(x=>[incidentKey(x),x])).values()].sort((a,b)=>Date.parse(b.event_time)-Date.parse(a.event_time)),next:data.next};
      });
    }).catch(e=>{if(!controller.signal.aborted)setPage(p=>({...p,busy:false,error:e.message}))});
    return ()=>controller.abort();
  },[api,request,days]);
  const rows=useMemo(()=>{
    const cache=new Map();
    return page.rows.filter(x=>{
      if(change)return matchesChange(x,change);
      if(!resource)return true;
      const rid=resourceId(x);
      if(!rid||!pathKind(x.rule))return false;
      if(rid===resource.id)return true;
      if(pathKind(x.rule)!=="Network"||!graph.data)return false;
      if(!cache.has(rid))cache.set(rid,new Set(pathsFrom(graph.data.nodes,rid).flat().map(n=>n.id)));
      return cache.get(rid).has(resource.id);
    });
  },[resource,change,page.rows,graph.data]);
  const recent=rows.filter(x=>!hours||Date.parse(x.event_time)>=Date.now()-hours*3600000);
  const filtered=recent.filter(x=>(mode==="Saved"?bookmarks.has(incidentKey(x)):mode!=="Paths"||pathKind(x.rule))
    &&(!risk||risk===x.severity)&&(!area||area===x.region)
    &&[query,search].every(q=>[incidentName(x),incidentActor(x),x.region,x.title,x.rule,x.compartment_id,x.resource_id,x.event_name].join(" ").toLowerCase().includes(q.trim().toLowerCase())));
  const detail=(x,back)=><Detail key={incidentKey(x)} item={x} api={api} admin={admin} graph={resource?graph:null} resource={resource} openResource={openResource}
    back={back} saved={bookmarks.has(incidentKey(x))} save={()=>{const k=incidentKey(x);if(bookmarks.has(k))bookmarks.delete(k);else bookmarks.add(k);redraw(v=>v+1)}}/>;
  const switchMode=(name,r="")=>{modeSet(name);setRisk(r);choose(null);setQuery("");setArea("")};
  const severity=[...new Set(rows.map(x=>x.severity).filter(Boolean))];
  return <section className="ci-panel">
    {!change&&<div className="ci-line"><h2>{overview?"Risk & change intelligence":resource?"Attack paths":"Investigations"}</h2>
      <select aria-label="Detection window" value={hours} onChange={e=>{limit(+e.target.value);choose(null)}}><option value="0">All loaded dates</option><option value="24">Last 24 hours</option><option value="168">Last 7 days</option></select>
    </div>}
    {!change&&<small>Based on {page.rows.length} loaded Audit detections{page.next?" · Partial history":""}. Paths describe possible access at event time. Saved items last until reload.</small>}
    {resource&&<Coverage graph={graph}/>}
    {page.error&&<p role="alert">Could not load Audit evidence. {page.error} <button onClick={()=>load({...request})}>Retry</button></p>}
    {page.busy&&<p role="status">Loading Audit evidence…</p>}
    {!change&&!resource&&<>
      <div className="ci-counts">{[["Critical changes","Changes","CRITICAL"],["High severity","Changes","HIGH"],["Potential paths","Paths",""],["Saved for review","Saved",""]].map(([label,m,r])=>
        <button key={label} onClick={()=>switchMode(m,r)}><b>{recent.filter(x=>r?x.severity===r:m==="Paths"?pathKind(x.rule):bookmarks.has(incidentKey(x))).length}</b>{label} ›</button>)}</div>
      <div className="ci-line">{["Changes","Paths","Saved"].map(m=><button key={m} aria-pressed={mode===m} onClick={()=>switchMode(m)}>{m==="Changes"?"Change intelligence":m==="Paths"?"Attack paths":"Saved"}</button>)}</div>
    </>}
    {selected?detail(selected,()=>choose(null)):change?rows.map(x=>detail(x)):<>
      <div className="ci-line">
        <input type="search" aria-label="Filter investigations" placeholder="Resource, actor or compartment" value={query} onChange={e=>setQuery(e.target.value)}/>
        <select aria-label="Impact severity" value={risk} onChange={e=>setRisk(e.target.value)}><option value="">All severities</option>{[...new Set([...severity,risk])].filter(Boolean).map(r=><option key={r}>{r}</option>)}</select>
        <select aria-label="Detection region" value={area} onChange={e=>setArea(e.target.value)}><option value="">All regions</option>{[...new Set(rows.map(x=>x.region).filter(Boolean))].map(r=><option key={r}>{r}</option>)}</select>
      </div>
      <div className="ci-list">{filtered.map(x=><button key={incidentKey(x)} onClick={()=>choose(x)}>
        <Level item={x}/><span><b>{x.title}</b><small>{incidentName(x)} · {incidentActor(x)}</small></span><small>{x.region} · {stamp(x.event_time)}</small><span>›</span></button>)}</div>
    </>}
    {!page.busy&&!page.error&&!selected&&!filtered.length&&<p>{change?"No matching Audit event ID for this change. Review the configuration evidence below.":"No matching detections in loaded records. This does not establish absence of exposure."}</p>}
    {page.next&&!selected&&!page.busy&&<button onClick={()=>load({next:page.next})}>Load more Audit detections</button>}
  </section>;
}

export class Intelligence extends React.Component {
  state={failed:false,expanded:false};
  static getDerivedStateFromError(){return {failed:true}}
  render(){
    if(this.state.failed)return <p role="alert">Investigation unavailable. Existing Compass records remain accessible.</p>;
    if(this.props.change)return <details className="ci-expand" onToggle={e=>this.setState({expanded:e.currentTarget.open})}>
      <summary>Change intelligence · Check Audit evidence</summary>{this.state.expanded&&<Panel {...this.props}/>}</details>;
    return <Panel {...this.props}/>;
  }
}
