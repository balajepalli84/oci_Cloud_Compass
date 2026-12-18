import ResizableTable from "./ResizableTable.jsx";
import React, {useEffect, useState} from "react";

const currentCycle = () => new Date().toISOString().slice(0,10);
const views = ["Overview","Tenancies","Rules","Reporting health"];
const states = ["Complete","Partial","Failed","Missing","Pending"];

function useFleetRead(api, route, revision) {
  const [result,setResult] = useState({});
  useEffect(() => {
    let active=true;
    if (route) api("GET",route).then(data=>{
      if(active)setResult({route,revision,data});
    }).catch(error=>{if(active)setResult({route,revision,error:error.message});});
    return ()=>{active=false;};
  },[api,route,revision]);
  return result.route===route && result.revision===revision ? result : {};
}

function TenancyDetail({api, row, cycle, Drawer, close}) {
  const history=useFleetRead(api,"fleet-history?"+new URLSearchParams({source:row.source,cycle}),0);
  const [chosen,setChosen]=useState(null);
  const snap=chosen || (row.complete?.run ? row.complete : history.data?.runs?.find(r=>r.state==="Complete") || row.latest);
  const params=new URLSearchParams({source:row.source, run:snap?.run || ""});
  const {data,error}=useFleetRead(api,snap?.run ? "fleet-run?"+params : "",0);
  return <Drawer wide onClose={close}>
    <h2>{row.name}</h2><p>{row.owner} · {row.environment}</p>
    <p>Latest attempt: {row.state} · Deadline: {row.due}</p>
    {row.latest?.run && <p>{row.latest.completed} of {row.latest.planned} jobs reported · {row.latest.run}</p>}
    {error && <p role="alert">{error}</p>}
    {snap?.run && !data && !error && <p>Loading run…</p>}
    {data && <><h3>{data.state} run · {data.cycle} UTC</h3><p>{data.run}</p>
      {data.state==="Complete" && <ResizableTable layout="fleet-run"><thead><tr>{["Rule","Severity","Open","New","Resolved","Suppressed"].map(x=><th key={x}>{x}</th>)}</tr></thead>
      <tbody>{[...data.rules].sort((a,b)=>b.open-a.open).map(r=><tr key={r.id}><td>{row.portal ?
        <a href={row.portal.replace(/\/$/,"")+"/#filters="+encodeURIComponent(JSON.stringify({q:r.id,findingView:"OPEN",days:7}))}
          target="_blank" rel="noreferrer">{r.id}</a> : r.id}</td><td>{r.severity}</td><td>{r.open}</td><td>{r.new}</td><td>{r.resolved}</td><td>{r.suppressed}</td></tr>)}</tbody></ResizableTable>}</>}
    <h3>Recent reports</h3>
    {history.error && <p role="alert">{history.error}</p>}
    {history.data?.runs.map(r=><p key={r.run}><button className="btn ghost" onClick={()=>setChosen(r)}>{r.run}</button> {r.state} · {r.completed}/{r.planned} jobs</p>)}
    {row.portal && <p><a href={row.portal} target="_blank" rel="noreferrer">Open source Compass</a></p>}
  </Drawer>;
}

function RuleList({api, cycle, tenancies, choose, revision}) {
  const [result,setResult]=useState({});
  useEffect(()=>{
    let active=true;
    (async()=>{
      const rules=new Map(), roster=new Map(tenancies.map(t=>[t.source,t]));
      let after="";
      do {
        const page=await api("GET","fleet-rules?"+new URLSearchParams({cycle,after}));
        if(!active)return;
        for(const item of page.items) {
          if(roster.get(item.source)?.complete?.run!==item.run)continue;
          for(const r of item.rules){
            const key=r.id+"@"+r.version;
            const group=rules.get(key) || {...r,open:0,assessed:0,sources:[]};
            group.assessed++;
            group.open+=r.open;
            if(r.open)group.sources.push(item.source);
            rules.set(key,group);
          }
        }
        after=page.after;
      } while(after);
      if(active)setResult({cycle,revision,rows:[...rules.values()].sort((a,b)=>b.sources.length-a.sources.length || b.open-a.open)});
    })().catch(e=>{if(active)setResult({cycle,revision,error:e.message});});
    return ()=>{active=false;};
  },[api,cycle,tenancies,revision]);
  if(result.cycle!==cycle || result.revision!==revision)return <p>Loading assessed rules…</p>;
  if(result.error)return <p role="alert">{result.error}</p>;
  if(!result.rows.length)return <p>No assessed rules from complete reports in this cycle.</p>;
  return <ResizableTable layout="fleet-rules"><thead><tr>{["Rule and version","Severity","Affected","Assessed","Open"].map(x=><th key={x}>{x}</th>)}</tr></thead>
    <tbody>{result.rows.map(r=><tr key={r.id+r.version}><td><button className="btn ghost" onClick={()=>choose(r)}>{r.id}</button> <small>{r.version}</small></td>
      <td>{r.severity}</td><td>{r.sources.length}</td><td>{r.assessed}</td><td>{r.open}</td></tr>)}</tbody></ResizableTable>;
}

function Trend({api, cycle, revision, selectCycle}) {
  const [days,setDays]=useState("");
  const {data,error}=useFleetRead(api,days ? "fleet-trend?"+new URLSearchParams({cycle,days}) : "",revision);
  return <section><label>Fleet history <select value={days} onChange={e=>setDays(e.target.value)}>
    <option value="">Choose a range</option><option value="7">7 cycles</option><option value="30">30 cycles</option>
  </select></label>
  {error && <p role="alert">{error}</p>}{days && !error && !data && <p>Loading history…</p>}
  {data && days && <ResizableTable layout="fleet-history"><thead><tr><th>UTC cycle</th><th>Complete / expected</th><th>Open Critical</th><th>Open High</th></tr></thead>
    <tbody>{data.days.map(d=><tr key={d.cycle}><td><button className="btn ghost" onClick={()=>selectCycle(d.cycle)}>{d.cycle}</button></td>
      <td>{d.reported} / {d.expected}</td><td>{d.reported ? d.critical : "—"}</td><td>{d.reported ? d.high : "—"}</td></tr>)}</tbody></ResizableTable>}</section>;
}

export default function Fleet({api,Drawer}){
  const [cycle,setCycle]=useState(currentCycle),[revision,setRevision]=useState(0),[view,setView]=useState("Overview");
  const [query,setQuery]=useState(""),[state,setState]=useState("All"),[severity,setSeverity]=useState("");
  const [rule,setRule]=useState(null),[selected,setSelected]=useState(null),[page,setPage]=useState(0);
  const {data,error}=useFleetRead(api,cycle ? "fleet-overview?"+new URLSearchParams({cycle}) : "",revision);
  function changeView(v){setView(v);setState("All");setQuery("");setRule(null);setSeverity("");setPage(0);setSelected(null);}
  const rows=data?.tenancies || [];
  const complete=rows.filter(t=>t.complete?.run);
  const filtered=rows.filter(t=>(view!=="Reporting health" || t.state!=="Complete") &&
    (state==="All" || t.state===state) && (!severity || t.complete?.counts?.[severity]>0) &&
    (!rule || rule.sources.includes(t.source)) && [t.name,t.owner,t.environment].some(v=>v.toLowerCase().includes(query.toLowerCase())))
    .sort((a,b)=>(b.complete?.counts?.CRITICAL || 0)-(a.complete?.counts?.CRITICAL || 0) || a.name.localeCompare(b.name));
  const start=Math.min(page,Math.max(0,Math.ceil(filtered.length/25)-1))*25;
  return <main className="fleet-page"><h1>Fleet</h1>
    <div className="fleet-controls"><label>Scan start date (UTC) <input type="date" value={cycle} onChange={e=>{setCycle(e.target.value);changeView(view);}}/></label>
      <button className="btn" onClick={()=>{setRevision(n=>n+1);setSelected(null);}}>Refresh fleet</button></div>
    <div className="view-toggle">{views.map(v=><button aria-pressed={view===v} key={v} onClick={()=>changeView(v)}>{v}</button>)}</div>
    {error ? <p role="alert">{error}</p> : !data ? <p>{cycle?"Loading fleet…":"Choose a scan date."}</p> : <>
    {view==="Overview" && <><div className="fleet-metrics">
      <button onClick={()=>changeView("Reporting health")}><span>Reporting coverage</span><strong>{complete.length} / {rows.length}</strong><small>Tenancies with a complete run</small></button>
      {["CRITICAL","HIGH"].map(s=><button key={s} onClick={()=>{changeView("Tenancies");setSeverity(s);}}><span>Open {s.toLowerCase()}</span>
        <strong>{complete.reduce((n,t)=>n+t.complete.counts[s],0)}</strong><small>Across {complete.length} complete tenancies</small></button>)}
      </div><div className="fleet-controls">{states.map(s=><button className="btn ghost" key={s} onClick={()=>{changeView("Tenancies");setState(s);}}>{s} · {rows.filter(r=>r.state===s).length}</button>)}</div></>}
    {view==="Overview" && <Trend api={api} cycle={cycle} revision={revision} selectCycle={day=>{setCycle(day);changeView("Tenancies");}}/>}
    {view==="Rules" ? <RuleList api={api} tenancies={rows} cycle={cycle} revision={revision} choose={r=>{changeView("Tenancies");setRule(r);}}/> :
      <><h2>{view==="Reporting health"?"Reporting exceptions":"Tenancies"}</h2>
        <div className="fleet-controls"><label>Search <input value={query} placeholder="Tenancy, owner or environment" onChange={e=>{setQuery(e.target.value);setPage(0);}}/></label>
        <label>Latest attempt <select value={state} onChange={e=>{setState(e.target.value);setPage(0);}}>{["All",...states].map(x=><option key={x}>{x}</option>)}</select></label>
        {(severity||rule) && <button className="btn" onClick={()=>{setSeverity("");setRule(null);}}>Clear {severity || rule.id} filter</button>}</div>
        <div className="fleet-scroll"><ResizableTable layout="fleet-tenancies"><thead><tr>{["Tenancy","Owner","Environment","Latest attempt","Critical","High","Complete run (UTC)"].map(c=><th key={c}>{c}</th>)}</tr></thead>
        <tbody>{filtered.slice(start,start+25).map(t=><tr key={t.source}><td><button className="btn ghost" onClick={()=>setSelected(t)}>{t.name}</button></td><td>{t.owner}</td>
          <td>{t.environment}</td><td>{t.state}</td><td>{t.complete?.counts?.CRITICAL ?? "—"}</td><td>{t.complete?.counts?.HIGH ?? "—"}</td><td>{t.complete?.run || "—"}</td></tr>)}</tbody></ResizableTable></div>
        {!filtered.length && <p>{rows.length?"No tenancies match.":"No tenancies enrolled for this cycle."}</p>}
        <div className="fleet-controls"><span>{filtered.length ? start+1 : 0}–{Math.min(start+25,filtered.length)} of {filtered.length}</span>
          <button className="btn" disabled={!start} onClick={()=>setPage(n=>n-1)}>Previous</button>
          <button className="btn" disabled={start+25>=filtered.length} onClick={()=>setPage(n=>n+1)}>Next</button></div></>}
    </>}
    {selected && <TenancyDetail row={selected} cycle={cycle} api={api} Drawer={Drawer} close={()=>setSelected(null)}/>}
  </main>;
}
