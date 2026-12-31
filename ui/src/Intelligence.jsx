import React,{useState,useEffect,useMemo} from "react";
import {filterChoices,publicPaths,auditPaths,incidentActor,resourceId,pathKind,descendants,mergeNodes,combinePaths,resourceTypes,probes} from "./intelligence.mjs";
import "./intelligence.css";
import {reviewGroups,preview,handoff,resourceFromPath,mergePathFindings,resourceTimeline,lifecycleEvents,evidenceState,reviewDiff} from "./pathReview.mjs";
import "./pathReview.css";
import {supportsIndexedHistory,loadResourceHistoryPage,foldChanges,foldActivity} from "./data.js";
import {currentIgnoredFields,categorizeActivity} from "./activity.js";

const bookmarks=new Set();
function SearchPicker({label,hint,value,options,onPick}) {
  const id=React.useId();
  const list=React.useRef(null);
  const [query,setQuery]=useState(null);
  const [cursor,setCursor]=useState(0);
  const open=query!==null;
  const current=options.find(o=>o.value===value)?.label||value;
  const matches=open?filterChoices(options,query):[];
  const active=Math.min(cursor,matches.length-1);
  function start(){
    if(open)return;
    setCursor(Math.max(0,options.findIndex(o=>o.value===value)));
    setQuery("");
  }
  function pick(option){
    if(!option)return;
    setQuery(null);
    if(option.value!==value)onPick(option.value);
  }
  useEffect(()=>{
    if(!open||active<0)return;
    const el=list.current, row=el?.children[active];
    if(!row)return;
    if(row.offsetTop<el.scrollTop)el.scrollTop=row.offsetTop;
    else if(row.offsetTop+row.offsetHeight>el.scrollTop+el.clientHeight)
      el.scrollTop=row.offsetTop+row.offsetHeight-el.clientHeight;
  },[open,active,query]);
  function keys(e){
    if(e.nativeEvent.isComposing)return;
    if(e.key==="Escape"&&open){
      e.preventDefault();e.stopPropagation();setQuery(null);
    }else if(e.key==="ArrowDown"||e.key==="ArrowUp"){
      e.preventDefault();e.stopPropagation();
      if(!open)start();
      else setCursor(Math.max(0,Math.min(matches.length-1,active+(e.key==="ArrowDown"?1:-1))));
    }else if(e.key==="Enter"){
      e.preventDefault();e.stopPropagation();
      if(open)pick(matches[active]);else start();
    }
  }
  return <div className="ap-picker">
    <label htmlFor={id}>{label}{hint}</label>
    <div className="ap-field">
      <input id={id} role="combobox" aria-label={label} autoComplete="off" spellCheck={false}
        aria-expanded={open} aria-autocomplete="list" aria-controls={open?id+"-list":undefined}
        aria-activedescendant={open&&active>=0?id+"-"+active:undefined}
        title={current} placeholder={"Search "+label.toLowerCase()+"…"} value={open?query:current}
        onFocus={start} onClick={start} onBlur={()=>setQuery(null)} onKeyDown={keys}
        onChange={e=>{setCursor(0);setQuery(e.target.value)}}/>
      <svg aria-hidden="true" width="16" height="16" viewBox="0 0 20 20" stroke="currentColor" fill="none" strokeWidth="1.8">
        <circle cx="8" cy="8" r="5.5"/><path d="M12 12l5 5"/>
      </svg>
      {open&&<div className="ap-options" ref={list} id={id+"-list"} role="listbox" aria-label={label}>
        {matches.map((option,i)=><div role="option" id={id+"-"+i} key={option.value}
          aria-selected={option.value===value} data-active={active===i}
          onMouseDown={e=>e.preventDefault()} onClick={()=>pick(option)}>{option.label}</div>)}
        {!matches.length&&<small role="status">No matches. Try another search.</small>}
      </div>}
    </div>
  </div>
}
const pickerOption=value=>({label:value,value});

const stamp=s=>s&&Number.isFinite(Date.parse(s))?new Date(s).toISOString().slice(0,19).replace("T"," ")+" UTC":"Time unavailable";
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
function Connector({label,time}){
  return <div className="ap-wire"><i aria-hidden="true"/>{label&&<span>{label}</span>}{time&&<small>{time}</small>}</div>
}
function Node({name,type,id,icon,tone,inspect}){
  return <button className={"ap-node ap-"+tone} title={name} onClick={()=>inspect({name,type,id})}>
    <i><Icon name={icon}/></i><span><small>{type}</small><b>{name}</b></span>
  </button>
}
const checks=new Map();
function Reachability({api,region,vnic,traffic}){
  const options=probes(traffic);
  const [choice,setChoice]=useState("");
  const flow=options.includes(choice)?choice:options[0];
  const key=JSON.stringify([region,vnic,flow]);
  const [version,update]=useState(0);
  const result=checks.get(key);
  useEffect(()=>{
    if(!result?.job||result.status!=="PENDING")return;
    const timer=setTimeout(async()=>{
      try{
        const response=await api("GET","path-check?"+new URLSearchParams({region,job:result.job}));
        checks.set(key,response);
      }catch(e){checks.set(key,{error:e.message,job:result.job})}
      update(i=>i+1);
    },8000);
    return ()=>clearTimeout(timer);
  },[key,result,version]);
  async function run(){
    if(result?.error&&result.job){
      checks.set(key,{status:"PENDING",job:result.job});update(i=>i+1);return;
    }
    const [protocol,port]=flow.split(" ");
    checks.set(key,{status:"STARTING"});update(i=>i+1);
    try{
      const response=await api("POST","path-check",{region,vnic,protocol,port:+port});
      checks.set(key,response);
    }catch(e){checks.set(key,{error:e.message})}
    update(i=>i+1);
  }
  if(!options.length)return null;
  const busy=["PENDING","STARTING"].includes(result?.status);
  const labels={REACHABLE:"Route allowed",UNREACHABLE:"Route blocked",INDETERMINATE:"Inconclusive",PRIVATE:"No primary public IP"};
  return <section className="ap-check">
    {options.length>1?<SearchPicker label="Protocol and port" options={options.map(pickerOption)} value={flow} onPick={setChoice}/>:<small>{flow}</small>}
    <button disabled={busy} onClick={run}>{busy?"Analyzing…":result?.error?"Retry":result?"Check again":"Check reachability"}</button>
    <div aria-live="polite">
      {result&&<strong data-status={result.status}>{labels[result.status]||(!busy&&"Unverified")}</strong>}
      {busy&&<small>OCI analysis can take several minutes.</small>}
      {(result?.message||result?.error)&&<small>{result.error||result.message}</small>}
      {result?.paths?.map((p,i)=><details key={i}><summary>Route {i+1} · {labels[p.status]||"Inconclusive"}</summary>
        {p.steps.map((step,j)=><small key={j}>{step.kind} · {step.actions.join(", ")||"Unknown"}</small>)}
      </details>)}
    </div>
  </section>
}
export function usePathDetail(row,days,load){
  const [result,setResult]=useState(null),[attempt,retry]=useState(0);
  const id=row.fromPath?row.id:"";
  useEffect(()=>{
    if(!id)return;
    const controller=new AbortController();
    setResult(null);
    const publish=value=>{if(!controller.signal.aborted)setResult({id,days,value})};
    load(id,days,controller.signal,publish,true).catch(()=>publish({parts:{findings:{rows:[]}},failures:{findings:true}}));
    return ()=>controller.abort();
  },[id,days,attempt,load]);
  if(!id)return row;
  if(result?.id!==id||result.days!==days)return {...row,pathStatus:"Loading findings…"};
  const detail=mergePathFindings(row,result.value);
  return detail.findingsIncomplete?{...detail,retryPath:()=>retry(n=>n+1)}:detail;
}

// Keep one recent view per API instance, in memory only. A manual refresh
// invalidates it, and an interrupted read resumes at the next page.
const recentInventory=new WeakMap();
function useInventory(api,base){
  const [state,set]=useState({});
  useEffect(()=>{
    if(!base)return;
    const last=recentInventory.get(api);
    const cacheKey=base.split("&refresh=")[0];
    const cached=last?.base===cacheKey&&Date.now()-last.time<900000?last.data:null;
    const stale=cached&&cached.next==null&&Date.now()-last.time>=120000;
    if(cached){
      set({base,data:cached,loading:stale||cached.next!=null,reused:true,stale});
      if(cached.next==null&&!stale)return;
    }
    const controller=new AbortController(),index=new Map((stale?[]:cached?.nodes||[]).map(n=>[n.id,n])),warnings=new Set(stale?[]:cached?.warnings||[]);
    const read=async()=>{
      let offset=cached?.next??0;
      do{
        const data=await api("GET",base+"&offset="+offset,null,controller.signal);
        if(controller.signal.aborted)return;
        for(const w of data.warnings||[])warnings.add(w);
        const nodes=mergeNodes(index,(data.nodes||[]).map(n=>({...n,inventoryAt:data.at})));
        if(data.next!=null&&data.next<=offset)throw Error("Invalid inventory continuation.");
        offset=data.next;
        const view={...data,nodes,warnings:[...warnings]};
        if(!stale||offset==null)recentInventory.set(api,{base:cacheKey,time:Date.now(),data:view});
        if(!stale||offset==null)set({base,data:view,loading:offset!=null});
      }while(offset!=null&&!controller.signal.aborted);
    };
    read().catch(e=>{if(!controller.signal.aborted){recentInventory.delete(api);set(prev=>({...(prev.base===base?prev:{}),base,error:e.message,loading:false}))}});
    return ()=>controller.abort();
  },[base,api]);
  return !base?{}:state.base===base?state:{loading:true};
}

function Diagram({entry:x,region,openResource,api,admin}){
  const [node,setNode]=useState(null),[page,turn]=useState(0),[paused,pause]=useState(false);
  function inspect(n){if(n.id&&openResource)openResource(n.id);else setNode(n)}
  const item=x.item, net=x.kind==="Network",identity=x.kind==="Identity";
  const groupSize=3, rows=x.routes.slice(page*groupSize,(page+1)*groupSize);
  const more=x.routes.length>groupSize;
  const title=item?.title;
  const traffic=x.live?x.traffic.join(" · "):item.event_name||item.rule;
  const targetId=x.live?x.rule.id:resourceId(item);
  const policy=["AD-004","AD-006"].includes(item?.rule);
  const ingress=net&&x.traffic.length?x.traffic.slice(0,3).join(" · ")+(x.traffic.length>3?" +"+(x.traffic.length-3)+" more":""):traffic;
  const origin=x.live?"Internet · "+x.source:x.source;
  return <section className="ap-visual" data-paused={paused} aria-label="Potential path diagram">
    <div className="ap-top"><div><strong>{x.live?"Public ingress":title}</strong><small>{x.live?"Current configuration":"Audit · "+stamp(item.event_time)} · {x.kind}</small></div>
      <button className="ap-motion" aria-pressed={paused} onClick={()=>pause(!paused)}>{paused?"▶ Resume flow":"Ⅱ Pause flow"}</button>
    </div>
    <div className="ap-caption">Arrows illustrate potential relationships, not measured traffic. Select a resource for details.</div>
    <div className="ap-canvas">
      <div className="ap-pair">
      <Node icon={identity?(policy?"shield":"person"):"globe"} tone="red" type={x.live?"Public source":x.labels[0]} id={policy?targetId:null} name={origin} inspect={inspect}/>
      <Connector label={ingress} time={item&&stamp(item.event_time)}/>
      <Node icon={identity?"key":net?"shield":"bucket"} tone="amber" name={x.target} type={x.rule?.type||x.labels?.[1]||title} id={policy?null:targetId} inspect={inspect}/>
      </div>
      <section className="ap-zone">
        <div className="ap-cap"><span>{identity?"Identity & access":"OCI region"} · {region||"Unspecified"}</span>
        {x.vcn&&<button onClick={()=>inspect(x.vcn)}>VCN · {x.vcn.name}</button>}</div>
        {rows.length>0?<><Connector label={x.live?"Attached resources":"Current inventory"}/>
        <div className="ap-branches" style={{"--count":rows.length}}>
          {rows.map((route,i)=><div className="ap-branch" key={i}>
            {route.map((n,k)=><React.Fragment key={n.id}>
              {k>0&&<Connector/>}
              <Node {...n} inspect={inspect} tone={n.type==="Subnet"?"blue":n.type==="VNIC"?"teal":"purple"}
                icon={({Subnet:"subnet",VNIC:"nic","Load balancer":"balancer"})[n.type]||"compute"}/>
            </React.Fragment>)}
            {admin&&x.live&&x.source==='0.0.0.0/0'&&route.some(n=>n.type==='VNIC')&&<Reachability key={route.find(n=>n.type==='VNIC').id} vnic={route.find(n=>n.type==='VNIC').id} traffic={x.traffic} region={region} api={api}/>}
          </div>)}
        </div>
        {more&&<div className="ap-pages"><button disabled={!page} onClick={()=>turn(page-1)}>← Previous</button>
          {page*groupSize+1}–{page*groupSize+rows.length} of {x.routes.length} branches
          <button disabled={(page+1)*groupSize>=x.routes.length} onClick={()=>turn(page+1)}>Next →</button></div>}
        </>:net&&<div className="ap-stop">No further attachments verified in this view</div>}
      </section>
      {node&&<div className="ap-inspect"><div><small>{node.type}</small><strong>{node.name}</strong>{node.id&&<small>{node.id}</small>}</div>
        <button aria-label="Close resource details" onClick={()=>setNode(null)}>×</button></div>}
    </div>
    <div className="ap-foot"><b>Potential path</b> · {net?"Membership alone cannot establish reachability. Verify routes, public addresses, host controls and listeners.":"Access was recorded at event time. Current effective privileges and actual use are unverified."}
      {x.live&&x.source==="0.0.0.0/0"&&x.routes.some(r=>r.some(n=>n.type==="VNIC"))&&probes(x.traffic).length>0&&<small>OCI Network Path Analyzer models the displayed port from 192.0.2.1 to the primary public IP. No packets are sent. Results are estimates, not proof of service access.</small>}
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
function useLifecycle(id){
  const [pages,setPages]=useState({}),[batch,request]=useState(0);
  const enabled=!!id&&supportsIndexedHistory();
  const parts=["activity","changes"];
  useEffect(()=>{
    if(!enabled)return;
    const controller=new AbortController();
    const timer=setTimeout(()=>{
      for(const part of parts){
        const previous=pages[part]?.data;
        if(previous&&previous.next==null)continue;
        setPages(old=>({...old,[part]:{data:previous,loading:true}}));
        loadResourceHistoryPage(id,part,previous,controller.signal).then(data=>{
          if(!controller.signal.aborted)setPages(old=>({...old,[part]:{data}}));
        }).catch(()=>{
          if(!controller.signal.aborted)setPages(old=>({...old,[part]:{data:previous,error:true}}));
        });
      }
    },batch?0:250);
    return ()=>{clearTimeout(timer);controller.abort()};
  },[id,enabled,batch]);
  const records=useMemo(()=>{
    const settings=pages.activity?.data?.settings;
    const ignored=currentIgnoredFields([...(settings?.ignore_fields||[]),...Object.values(settings?.categories||{}).flat()],settings?.transitions||{});
    return {activity:foldActivity(pages.activity?.data?.rows||[]).map(a=>categorizeActivity(a,ignored)),
      changes:foldChanges(pages.changes?.data?.rows||[])};
  },[pages]);
  const busy=enabled&&parts.some(k=>!pages[k]||pages[k].loading);
  const error=parts.some(k=>pages[k]?.error), more=parts.some(k=>pages[k]?.data?.next!=null);
  return {...records,busy,error,more,enabled,load:()=>request(n=>n+1)};
}

const caseStates=["Open","Assigned","In progress","Pending verification","Resolved","Reopened"];
function Investigation({api,seed,reload,close}){
  const [draft,edit]=useState(seed),[message,notify]=useState(""),[busy,setBusy]=useState(false);
  function field(key,label,options,max=160){
    const props={value:draft[key]||"",onChange:e=>edit({...draft,[key]:e.target.value})};
    return <label>{label}{options?<select {...props}>{options.map(v=><option key={v}>{v}</option>)}</select>:
      key==="notes"||key==="verification"?<textarea {...props} rows="2" maxLength={max}/>:
      <input {...props} maxLength={max} type={key==="due"?"date":"text"}/>}</label>
  }
  async function save(){
    setBusy(true);notify("");
    const {updated,history,created,id,...data}=draft;
    try{
      const reply=await api("POST","investigations",{...data,expected:updated||""});
      edit(reply.item);reload();notify(reply.audited?"Investigation saved":"Saved · Audit receipt unavailable");
    }catch(e){notify(e.message)}finally{setBusy(false)}
  }
  return <section className="case-form">
    <div className="ev-heading"><strong>{draft.name||draft.resource}</strong><button className="ap-save" onClick={close}>Close</button></div>
    <small>Shared with Compass administrators · {draft.region}</small>
    <p>{draft.action} · {draft.when}<br/>{draft.summary}</p>
    <small>{draft.resource} {draft.rule} {draft.event}</small>
    <fieldset disabled={busy}>
      {field("status","Status",caseStates)}{field("owner","Owner")}
      {field("due","Due date")}{field("impact","Business impact",["Unclassified","Low","Medium","High","Critical"])}
      {field("application","Application",null,120)}
      {field("notes","Investigation notes",null,1500)}
      {field("verification","Verification notes",null,500)}
    </fieldset>
    <button disabled={busy} className="pr-primary" onClick={save}>{busy?"Saving…":"Save investigation"}</button>
    <span role="status"> {message}</span>
    {!!draft.history?.length&&<details><summary>Status history</summary>{draft.history.map(h=><p key={h.at}>{stamp(h.at)} · {h.status} · {h.by}</p>)}</details>}
  </section>
}
function CaseList({items,open}){
  const [state,filter]=useState("");
  const rows=items.filter(r=>!state||r.status===state).sort((a,b)=>b.updated.localeCompare(a.updated));
  return <section className="case-list">
    <div className="pr-filters"><button aria-pressed={!state} onClick={()=>filter("")}>All investigations · {items.length}</button>
      {caseStates.map(v=><button key={v} aria-pressed={v===state} onClick={()=>filter(v)}>{v} · {items.filter(i=>i.status===v).length}</button>)}</div>
    {!rows.length&&<p>No investigations in this view.</p>}
    {rows.map(r=><button className="case-row" key={r.id} onClick={()=>open(r)}>
      <span><b>{r.name||r.resource}</b><small>{r.action} · {r.when}</small></span>
      <span>{r.impact} · {r.application||r.region}</span><span>{r.owner||"Unassigned"} · {r.status}</span><span>{r.due||"No due date"} →</span>
    </button>)}
  </section>
}

function EvidencePane({point,current,id,name,region,scope,observed,actions,history,investigate,baseKey,related,openResource,business={}}){
  const confidence=evidenceState(point,current,history);
  const [status,notify]=useState("");
  const a=point?.a,c=point?.c,item=point?.history?null:current.item;
  const record=item||a||c;
  const when=point?stamp(new Date(point.time).toISOString()):item?stamp(item.event_time):"No event selected";
  const action=point?.title||item?.event_name||"Current configuration";
  const actor=record?.actor||a?.actor||c?.actor;
  const eventId=item?.event_id||a?.event_id;
  const description=point?.metadata?"Creation time recorded in the resource configuration. Actor details require a matching audit event.":item?.reason||item?.title||a?.description||
    (point?.label==="First seen"?"This scan first recorded the resource. Its creation time is unknown.":
      point?.history?"Recorded in resource history. Check the actor and operation against the approved change.":
      "Current inventory observation. An inventory read does not establish when a rule was created.");
  const fields=[["Timestamp",when],["Actor / principal",actor?.principal_name||actor?.principal_id],
    ["Event action",action],["Target",name],["Event ID",eventId],["Rule",item?.rule],
    ["Request ID",a?.request_id||item?.request_id],["Change ID",c?.change_id],["Event source",a?.source||item?.event_source||c?.time_source],
    ["Region",region],["Compartment",scope],["Owner",business.owner],["Application",business.application],["Environment",business.environment],["Criticality",business.criticality],["Classification",business.classification],["Compliance & tags",[item?.compliance,item?.tags].flat().filter(v=>typeof v==="string").join(" · ")]];
  const diff=reviewDiff(c,a);
  const score=item?.risk_score??item?.score, risk=item?.severity||item?.risk_level;
  const details=point?.history?[]:current.traffic;
  const exportData={resource:id,description,fields:Object.fromEntries(fields.filter(([,v])=>v)),risk,score,details,confidence,changes:diff};
  function download(){
    const url=URL.createObjectURL(new Blob([JSON.stringify(exportData,null,2)],{type:"application/json"}));
    const link=document.createElement("a");link.href=url;link.download="compass-evidence.json";link.click();setTimeout(()=>URL.revokeObjectURL(url),10000);
  }
  return <section className="ev-panel" aria-label="Evidence and verification">
    <div className="ev-heading"><strong>Evidence &amp; Verification</strong>
      <span>{[typeof risk==="string"?risk:null,Number.isFinite(score)?"Score "+score:null].filter(Boolean).join(" · ")|| (item?"Audit":point?.history?"History":"Inventory")}</span></div>
    {id&&<div className="ev-id"><span>{id}</span><button aria-label="Copy resource ID" title="Copy resource ID" onClick={async()=>{
      try{await navigator.clipboard.writeText(id);notify("Copied")}catch{notify("Select the ID to copy")}}}>{status||"⧉"}</button></div>}
    {actions}
    <div className="ev-confidence">{confidence}{history.error&&confidence!=="Partial evidence"?" · Partial history":""}</div>
    {investigate&&id&&region&&<button className="case-start" onClick={()=>investigate({resource:id,path:baseKey,region,name:String(name||id).slice(0,300),
      event:String(eventId||c?.change_id||"").slice(0,512),rule:item?.rule||"",when,action:String(action).slice(0,240),
      summary:String(description).slice(0,600),owner:business.owner||"",application:business.application||"",status:"Open",impact:["Low","Medium","High","Critical"].find(v=>v.toLowerCase()===business.criticality?.toLowerCase())||"Unclassified"})}>Investigate →</button>}
    <p className="ev-note"><b>{point?.label||"Observation"} · </b>{description}</p>
    <dl>{fields.map(([label,value],i)=>i<6||value?<div key={label}><dt>{label}</dt><dd>{value||"Not recorded"}</dd></div>:null)}</dl>
    {details.length>0&&<div className="ev-info"><b>Evidence</b>{details.map((v,i)=><div key={i}>{v}</div>)}</div>}
    {!!diff.length&&<section className="ev-info"><b>Before and after</b>
      {diff.map((d,i)=><div className="ev-diff" key={i}><strong>{d.path} · {d.op}</strong>
        <div><small>Before</small>{d.before}</div><div><small>After</small>{d.after}</div></div>)}</section>}
    {!!related.length&&<details className="ev-info"><summary>Related resources ({related.length})</summary>
      <small>Current inventory references · access unverified</small>
      {related.map(n=><button className="case-ref" key={n.id} onClick={()=>openResource?.(n.id)}>{n.type} · {n.name||n.id} →</button>)}</details>}
    <div className="ev-info"><b>Verification</b>{point?.history?"Use the event and change IDs to confirm the recorded operation.":current.live?"Inventory confirms the displayed configuration. Reachability remains unverified.":"Audit records the event. Current permissions remain unverified."}
    {item?.review?.map((v,i)=><p key={i}>{v}</p>)}</div>
    {(a||item||c)&&<details className="ev-info"><summary>Event log</summary>{fields.filter(([,v])=>v).map(([k,v])=><p key={k}>{k} · {v}</p>)}</details>}
    <div className="ev-bottom"><button onClick={()=>window.print()}>Print / PDF</button><button onClick={download}>Download evidence</button></div>
  </section>
}

function ResourceTimeline({points,selected,history,choose}){
  const index=points.indexOf(selected);
  const last=points.length-1;

  const format=t=>new Date(t).toISOString().replace("T"," ").slice(0,19);
  const created=points.find(p=>p.label==="Created");
  const start=Math.max(0,Math.min(index-2,last-4));
  return <section className="pr-time" aria-label="Resource timeline">
    <div className="pr-timehead"><strong>Resource timeline</strong><span>{index<0?points.length+" recorded":last? (index+1)+" of "+points.length:"One observation"} · UTC</span></div>
    <div className="pr-ticks" role="group" aria-label="Loaded observations for this resource">
      {points.slice(start,start+5).map((p,i)=><button key={p.key} title={format(p.time)+" UTC · "+p.title}
        aria-pressed={p===selected} onClick={()=>choose(p)} aria-label={(p.label||"Audit")+" "+format(p.time)+" UTC · "+p.title}>
        <span>{p.label||"Audit"}</span><i/><b>{format(p.time).slice(5,10)}<br/>{format(p.time).slice(11)}</b></button>)}
    </div>
    {last>0&&<input type="range" min="0" max={last} value={index<0?last:index} aria-label="Browse resource observations"
      aria-valuetext={selected?format(selected.time)+" UTC · "+selected.title:"Select an event"} onChange={e=>choose(points[Number(e.target.value)])}/>}
    <div className="pr-when" aria-live="polite">{selected?<><strong>{selected.label} · {selected.title}</strong> · {format(selected.time)} UTC</>:points.length?"Select an event to inspect its evidence":history.busy?"Loading recorded events…":history.error?"History could not be fully loaded":history.enabled?"No recorded events in the loaded history":"Indexed resource history is unavailable"}</div>
    <div className="ev-load">{created&&<button onClick={()=>choose(created)}>Created · {format(created.time)} UTC</button>}{history.busy?"Loading activity and changes…":history.error?"Partial history":!history.enabled?"Path observations only":!points.some(p=>p.label==="Created")?"Creation time unavailable":""}
      {!history.busy&&(history.more||history.error)&&<button onClick={history.load}>{history.error?"Retry history":"Load older history"}</button>}</div>
  </section>
}
function Review({group:baseGroup,groups,current:baseRow,choose,region,scope,observed,openResource,api,admin,update,nodes,resource,investigate}) {
  const [pick,selectPoint]=useState(null);
  const event=pick?.row===baseRow.key&&baseGroup.rows.some(r=>r.events?.includes(pick.item))?pick.item:baseRow.item;
  const detail=event&&event!==baseRow.item?auditPaths([event],nodes,resource)[0]:null;
  const current=detail?{...detail,events:[event]}:baseRow;
  const group=detail?reviewGroups([current])[0]:baseGroup;
  const [fix,setFix]=useState(false),[copied,setCopied]=useState("");
  const {guide,rows,live,name,id}=group;
  useEffect(()=>{setFix(false);setCopied('')},[group.key]);
  const history=useLifecycle(id);
  const snapshot=useRead(api,admin&&id?"resource-snapshot?"+new URLSearchParams({id}):null);
  const createdAt=snapshot.data?.fields?.time_created;
  const related=useMemo(()=>{
    if(!id)return [];
    const refs=new Set(nodes.find(n=>n.id===id)?.uses||[]);
    return nodes.filter(n=>n.id!==id&&(refs.has(n.id)||n.uses?.includes(id)));
  },[nodes,id]);
  const points=useMemo(()=>lifecycleEvents(resourceTimeline(groups,baseGroup,observed),id,history.activity,history.changes,createdAt),
    [groups,baseGroup,observed,id,history.activity,history.changes,createdAt]);
  const selected=(pick?.row===baseRow.key&&points.find(p=>p.history&&p.key===pick.history))||
    points.find(p=>p.group===baseGroup&&p.item===event);
  const saved=bookmarks.has(baseRow.key);
  const plan=handoff(group,region,scope,observed);
  async function copy(){
    try {await navigator.clipboard.writeText(plan);setCopied("Copied")}
    catch {setCopied("Select and copy the plan below")}
  }
  const actions=(<div className="pr-actions">
        {id&&openResource&&<button className="ap-save" onClick={()=>openResource(id)}>Open resource →</button>}
        <button className="ap-save" aria-pressed={saved}
          title={saved?"Remove this bookmark":"Bookmark this path in Saved only until you reload this tab"}
          onClick={()=>{
          if(saved)bookmarks.delete(baseRow.key);else bookmarks.add(baseRow.key);update(v=>v+1)
        }}>{saved?"★ Saved":"☆ Bookmark"}</button>
        <button className="pr-primary" onClick={()=>setFix(!fix)} aria-expanded={fix}>{fix?"Show diagram":selected?.history?"Path fix plan":"How to fix"}</button>
        </div>);
  return <div className="pr-detail">
    <div className="ev-main">
    <article className="pr-card">
      <div className="pr-head"><div><small className="pr-tag">{[region,scope].filter(Boolean).join(" · ")}</small>
        <h3>{name}</h3></div>{fix&&actions}</div>
      {live && rows.length>1&&<div className="pr-sources">{rows.map(r=><button key={r.key} aria-pressed={r===current} onClick={()=>choose(r.key)}>
          {r.source.includes(":")?"IPv6":"IPv4"} · {r.source}</button>)}</div>
      }
      {fix&&<div className="pr-plan">
      <h3>{guide.title}</h3>
      {live?<p>{rows.map(r=>r.source+" · "+r.traffic.join(", ")).join(" / ")}</p>:<p>{current.item.title} · {stamp(current.item.event_time)} · Current access is unverified.</p>}
      <div className="pr-place">{guide.location}</div>
      <ol>{guide.steps.map((s,i)=><li key={i}><div><b>{["Check first","Make the change","Verify"][i]}</b><p>{s}</p></div></li>)}</ol>
      <details className="pr-preview"><summary>{live?"Preview the fix":"What if this was already fixed?"}</summary>
        <p>{preview(group,groups)}</p><small>Estimate for the filtered list only. No OCI changes are made.</small></details>
      <footer>
        <button className="ap-save" onClick={copy}>Copy fix plan</button>
        <small role="status">{copied}</small></footer>
      {copied&&copied!=="Copied"&&<textarea aria-label="Fix plan" readOnly rows={7} value={plan} onFocus={e=>e.target.select()}/>}
      </div>}
    </article>
    {!fix&&<ResourceTimeline points={points} selected={selected} history={history} choose={p=>{
      setCopied("");
      if(p.history){selectPoint({row:baseRow.key,item:event,history:p.key});return}
      const row=p.group.rows[0].key;selectPoint({row,item:p.item});choose(row);
    }}/>}
    {!fix&&selected?.history&&<section className="ap-visual" data-paused="true">
      <div className="ap-top"><strong>{selected.label} · {selected.title}</strong>
        <button className="ap-save" onClick={()=>selectPoint(null)}>Return to path</button></div>
      <div className="ap-canvas"><div className="ap-pair">
        <div className="ap-node ap-red"><i><Icon name="person"/></i><span><small>Recorded actor</small>
          <b>{incidentActor(selected.a?.actor?selected.a:selected.c||{})}</b></span></div>
        <Connector label={selected.title} time={stamp(new Date(selected.time).toISOString())}/>
        <Node name={name} id={id} type="Resource" icon="shield" tone="amber" inspect={()=>openResource?.(id)}/>
      </div></div>
    </section>}
    {!fix&&!selected?.history&&<Diagram key={current.key} entry={current} region={region} openResource={openResource} api={api} admin={admin}/>}
    </div>
    {!fix&&<EvidencePane key={selected?.key||baseRow.key} point={selected} current={current} id={id} name={name}
      region={region} scope={scope} observed={observed} actions={actions} history={history} investigate={investigate} baseKey={baseRow.key} related={related} business={snapshot.data?.business} openResource={openResource}/>}
  </div>
}
function Panel({api,admin,resource,scope,path,region,openResource}){
  const [caseRev,reloadCases]=useState(0),[draft,editCase]=useState(null),[queue,showQueue]=useState(false);
  const cases=useRead(api,admin?"investigations?revision="+caseRev:null);
  const investigate=seed=>editCase(cases.data?.items?.find(r=>r.resource===seed.resource&&r.region===seed.region&&r.path===seed.path)||seed);
  const [family,setFamily]=useState("");
  const [selected,choose]=useState(""),[query,filter]=useState(""),[kind,setKind]=useState(""),[onlySaved,showSaved]=useState(false);
  const [place,setPlace]=useState(null),[rev,refresh]=useState(0),[bookmarkVersion,update]=useState(0);
  const [audit,setAudit]=useState({items:[],loading:true}),[request,load]=useState({});
  const scopes=useRead(api,admin?"dependencies?exposure=scopes&refresh="+rev:null);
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
  const first=resource?null:audit.items.find(x=>pathKind(x.rule)&&options?.regions.includes(x.region)&&options.scopes.some(c=>c.id===x.compartment_id));
  const area=region||place?.region||first?.region||options?.home||"";
  const compartment=scope||place?.scope||options?.scopes.find(c=>path&&c.path===path)?.id||first?.compartment_id||options?.root||"";
  const graph=useInventory(api,admin&&area&&compartment&&(resource||place||!audit.loading||audit.items.length)?
    "dependencies?"+new URLSearchParams({region:area,scope:compartment,exposure:"tree",refresh:rev}):null);
  const nodes=graph.data?.nodes||[];
  const byId=useMemo(()=>new Map(nodes.map(n=>[n.id,n])),[graph.data]);
  const scopesList=useMemo(()=>options?[...options.scopes].sort((a,b)=>a.path.localeCompare(b.path)):
    [...new Set(audit.items.map(x=>x.compartment_id).filter(Boolean))].map(id=>({id,path:id})),[options,audit.items]);
  const names=new Map(scopesList.map(c=>[c.id,c.path]));
  const regions=options?.regions||[...new Set(audit.items.map(x=>x.region).filter(Boolean))].sort();
  const included=useMemo(()=>descendants(scopesList,compartment),[scopesList,compartment]);
  const all=useMemo(()=>{
    const records=audit.items.filter(x=>(!area||x.region===area)&&(!compartment||included.has(x.compartment_id)||resource&&resourceId(x)===resource.id));
    return combinePaths(publicPaths(nodes,resource),auditPaths(records,nodes,resource));
  },[graph.data,resource,area,included,audit.items,compartment]);
  const types=useMemo(()=>[...new Set(all.flatMap(resourceTypes).concat(kind||[]))].sort(),[all,kind]);
  const needle=query.trim().toLowerCase();
  const matches=useMemo(()=>all.filter(x=>(!onlySaved||bookmarks.has(x.key))&&(!kind||resourceTypes(x).includes(kind))
    &&(!needle||[x.kind,x.target,x.source,...x.traffic,x.rule?.name,x.rule?.id,x.rule?.compartment,
      ...x.events.flatMap(e=>[e.title,e.region,e.compartment_id,e.resource_id,incidentActor(e)]),
      ...x.routes.flat().flatMap(n=>[n.name,n.id])].join(" ").toLowerCase().includes(needle))),[all,onlySaved,kind,needle,bookmarkVersion]);
  const rows=useMemo(()=>matches.filter(x=>!family||x.kind===family),[matches,family]);
  const groups=useMemo(()=>reviewGroups(rows),[rows]);
  const current=rows.find(x=>x.key===selected)||groups[0]?.rows[0];
  const active=groups.find(g=>g.rows.includes(current));
  function openPath(id){
    const node=byId.get(id)||{id,name:active.name,type:resourceTypes(current)[0],compartment:current.item?.compartment_id};
    openResource(id,resourceFromPath(id,node,current.item?.region||area,names));
  }
  function move(value){setPlace({region:area,scope:compartment,...value});choose("");filter("");setKind("");showSaved(false);setFamily("")}
  const ready=graph.loading||scopes.loading||audit.loading;
  return <section className="ap">
    <div className="ap-heading"><h2>Attack Paths (Beta)</h2>
      <button className="ap-save" onClick={()=>{recentInventory.delete(api);refresh(v=>v+1);load({});choose("")}}>↻ Refresh</button></div>
    {admin&&<div className="case-tools">
      <button className="ap-save" aria-pressed={queue} onClick={()=>showQueue(!queue)}>{queue?"Hide investigations":"Investigations"} · {cases.data?.items?.length??"…"}</button>
      {cases.error&&<span role="alert">Cases unavailable · {cases.error}</span>}
      {(queue||cases.error)&&<button className="ap-save" onClick={()=>reloadCases(n=>n+1)}>Reload cases</button>}
    </div>}
    {queue&&cases.data&&<CaseList items={cases.data.items} open={editCase}/>}
    {draft&&<div className="case-shade"><Investigation key={draft.path} api={api} seed={draft} reload={()=>reloadCases(n=>n+1)} close={()=>editCase(null)}/></div>}
    <div className="ap-tools">
      {!resource&&<>
        <SearchPicker label="Region" value={area} onPick={region=>move({region})}
          options={[...(!options?[{value:"",label:"All regions"}]:[]),...regions.map(pickerOption)]}/>
        <SearchPicker label="Compartment" hint={options?" · includes subcompartments":""} value={compartment}
          onPick={scope=>move({scope})} options={[
            ...(!options?[{value:"",label:"All available compartments"}]:[]),
            ...scopesList.map(c=>({value:c.id,label:c.path==="/"?"Tenancy root":c.path||c.id}))
          ]}/>
      </>}
      <SearchPicker label="Resource type" value={kind} onPick={value=>{setKind(value);choose("")}}
        options={[{value:"",label:"All resource types"},...types.map(pickerOption)]}/>
      <button className="ap-save" aria-pressed={onlySaved} onClick={()=>showSaved(!onlySaved)}>{onlySaved?"★ Show all":"☆ Saved only"}</button>
    </div>
    <div className="pr-filters" role="group" aria-label="Path category">{["","Network","Identity","Public storage"].map(k=>
      <button key={k} aria-pressed={family===k} onClick={()=>{setFamily(k);choose("")}}>{k||"All paths"} <b>{k?matches.filter(r=>r.kind===k).length:matches.length}</b></button>)}</div>
    <small>{rows.length} {rows.length===1?"path":"paths"} · {groups.length} {groups.length===1?"review":"reviews"}{graph.data&&" · "+graph.data.done+" of "+graph.data.total+" compartments checked"}
      {(ready||graph.error||audit.error||scopes.error||graph.data?.warnings?.length>0)&&" · Partial results"}
      {graph.loading&&" · Checking network rules…"}{graph.stale?" · Previous inventory shown":graph.reused&&" · Recent inventory"}{audit.next&&" · More events available"}{!admin&&" · Based on loaded Audit events"}</small>
    {ready&&<progress className="ap-progress" aria-label="Loading path inventory" max={graph.data?.total||1} value={graph.data?.done}/>}
    {[audit.error,graph.error,scopes.error,...(graph.data?.warnings||[]).slice(0,3)].filter(Boolean).map((v,i)=><p className="ap-warn" key={i}>{v}</p>)}
    {graph.data?.warnings.length>3&&<small>{graph.data.warnings.length-3} additional coverage warnings</small>}
    <div className="ap-layout">
      <aside><input type="search" aria-label="Filter attack paths" placeholder="Search paths…" value={query} onChange={e=>filter(e.target.value)}/>
        {groups.length>0&&<small>Current settings first · grouped by resource</small>}
        <div className="ap-list">{groups.map(g=><button key={g.key} aria-pressed={active===g} onClick={()=>choose(g.rows[0].key)}>
          <small>{g.live?"Current · "+g.rows[0].rule.type:"Audit · "+g.kind}</small><b>{g.name}</b>
          <span>{g.guide.title}</span>
          <small>{g.rows.length>1?g.rows.length+" paths · ":""}{names.get(g.rows[0].rule?.compartment||g.rows[0].item?.compartment_id)||g.rows[0].item?.region}</small>
        </button>)}</div>
        {audit.next&&<button disabled={audit.loading} onClick={()=>load({next:audit.next})}>Load older events</button>}
      </aside>
      {current?<Review key={JSON.stringify([active.id||active.key,area,compartment,rev])}
        investigate={admin&&cases.data?investigate:null} group={active} groups={groups} current={current} choose={choose} nodes={nodes} resource={resource} region={current.item?.region||area}
        scope={names.get(current.rule?.compartment||current.item?.compartment_id)} observed={graph.data?.at}
        openResource={openResource&&openPath} update={update} api={api} admin={admin}/>:
      <div className="ap-empty" role="status">{ready?<><strong>Loading inventory</strong><p>{graph.data?graph.data.done+" of "+graph.data.total+" compartments checked":"Reading scope and audit history…"}</p><small>Results appear as each batch arrives. Choose a smaller compartment for a quicker review.</small></>:onlySaved?"No saved paths match these filters.":"No matching paths in the available evidence. Try another filter or load older events."}
      {(family||kind||onlySaved||query)&&<button className="ap-save" onClick={()=>{setFamily("");setKind("");showSaved(false);filter("");choose("")}}>Clear filters</button>}</div>}
    </div>
    <small>{graph.data&&"Inventory last refreshed "+stamp(graph.data.at)+" · "}Bookmarks clear on reload. Saved investigations persist.</small>
  </section>
}
export class AttackPaths extends React.Component {
  state={failed:false};
  static getDerivedStateFromError(){return {failed:true}}
  render(){return this.state.failed?<p role="alert">Attack paths unavailable. Refresh to retry.</p>:<Panel {...this.props}/>}
}
