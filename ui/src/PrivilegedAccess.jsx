import ResizableTable from "./ResizableTable.jsx";
import React,{useEffect,useMemo,useState} from "react";
import {indexAccess} from "./accessPaths.mjs";
import ActionButton, { Pending } from "./ActionButton.jsx";

import ResourceOcid,{OcidText} from "./ResourceOcid.jsx";

const priorities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
const priorityName = level => level.charAt(0) + level.slice(1).toLowerCase();
const disabledSuffix = item => item.kind === "Confidential application" && item.active === false ? " (Disabled)" : "";
const rejectedTab = "Rejected requests";

const activityHelp={
  actor:"Audit requests made by this user or application, including the resources it acted on.",
  target:"Audit requests that changed or targeted this item, including who made each request.",
  credentials:"Audit events for credentials associated with this profile, such as creating an API key or resetting a password."
};

function dateText(value) {
  if (!value) return "Unavailable";
  const date=new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function History({api,profile,direction,query}) {
  const credentialView=direction==="credentials";
  const [result,setResult]=useState({rows:[],loading:true});
  useEffect(()=>{
    let current=true;
    setResult({rows:[],loading:true});
    api("POST","privileged-activity",{id:profile.id,direction:credentialView?"target":direction,...query}).then(data=>{
      if(current) setResult(data);
    }).catch(e=>{if(current)setResult({rows:[],error:e.message});});
    return ()=>{current=false;};
  },[api,profile.id,direction,query]);
  async function more() {
    try {
      const data=await api("POST","privileged-activity",{id:profile.id,direction:credentialView?"target":direction,...query,next:result.next});
      setResult({rows:[...result.rows,...data.rows],next:data.next});
    } catch(e){setResult({...result,error:e.message});}
  }
  const rows=(result.rows || []).filter(r=>!credentialView || /credential|token|apikey|signingkey|password|secret/i.test([r.event_name,r.operation,r.label].join(" ").replace(/[ _-]/g,"")));
  return <div>{result.loading ? <p>Loading Audit activity…</p> : result.error ? <p role="alert">{result.error}</p> :
    !rows.length ? <p className="mute">{credentialView?"No credential operations on this page.":query?.live?"No matching OCI Audit events for this day and region.":"No matching events in retained Compass Audit activity."}</p> :
    <ResizableTable layout="access-activity" className="dt"><thead><tr><th>Time</th><th>Activity</th><th>Actor</th><th>Resource</th><th>Region</th><th>Response</th></tr></thead>
    <tbody>{rows.map((r,i)=><tr key={i}><td>{dateText(r.event_time)}</td><td>{r.event_name || r.label || r.operation}</td>
    <td><OcidText value={r.actor?.principal_name || r.actor?.principal_id || "Unavailable"}/></td><td><OcidText value={r.resource?.name || r.resource?.id}/></td><td>{r.region}</td><td>{r.status || "—"}</td></tr>)}</tbody></ResizableTable>}
    {result.next && <ActionButton className="btn ghost" working="Loading…" onClick={more}>Older activity</ActionButton>}</div>;
}

function GrantHistory({api, profile}) {
  const [result, setResult] = useState({rows:[]});
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [attempt, setAttempt] = useState(0);
  useEffect(()=>{
    let active=true;
    setLoading(true); setError("");
    api("POST","privileged-activity",{id:profile.id,direction:"grant-history"}).then(page=>{
      if(active) setResult(page);
    }).catch(e=>{if(active)setError(e.message);}).finally(()=>{if(active)setLoading(false);});
    return ()=>{ active=false; };
  },[api,profile.id,attempt]);
  async function more() {
    setError("");
    try {
      const page=await api("POST","privileged-activity",{id:profile.id,direction:"grant-history",next:result.next});
      setResult({rows:[...result.rows,...page.rows],next:page.next});
    } catch(e){setError(e.message);}
  }
  return <div><div className="sec">Grant changes</div>
    {loading && <Pending>Loading grant history…</Pending>}
    {error && <p role="alert">{error} {!result.next && <button className="btn ghost" onClick={()=>setAttempt(n=>n+1)}>Retry</button>}</p>}
    {!loading && !error && !result.rows.length && <p className="mute">No grant additions or removals recorded for this profile.</p>}
    <div className="tl">{[...result.rows].sort((a,b)=>b.at.localeCompare(a.at)).map(change=><div className="it" key={change.id}>
      <b>{dateText(change.at)}</b> · Detected by scan · {change.rule}
      {["added","removed"].map(kind=>change[kind]?.length>0 && <div key={kind}>
        <strong>{kind==="added"?"Added":"Removed"}</strong><ul>{change[kind].map((g,i)=>
          <li key={i}><OcidText value={g.access}/> · <OcidText value={g.source_label || g.source}/>
            {g.policy_name && <> · {g.policy_name}</>}{g.statement && <div><code>{g.statement}</code></div>}</li>)}</ul></div>)}
    </div>)}</div>
    {result.next && <ActionButton className="btn ghost" onClick={more}>More grant changes</ActionButton>}</div>;
}

function ProfileHistory(props) {
  const [open,setOpen] = useState(false);
  return <details onToggle={e=>setOpen(e.currentTarget.open)}><summary>Change history</summary>
    {open && <ProfileHistoryDetails {...props}/>}</details>;
}

function ProfileHistoryDetails({api, profile, ResourceTimeline, changeOverrides}) {
  const [explanation,setExplanation]=useState(null),[error,setError]=useState("");
  const [attempt,setAttempt]=useState(0);
  const subject=profile.resource_id || profile.id;
  const [target,setTarget]=useState(subject);
  const options=new Map([[subject,profile.name]]);
  for(const g of profile.grants || []) {
    if(g.group_ocid) options.set(g.group_ocid,g.group_name || g.group_ocid);
    if(g.policy_id) options.set(g.policy_id,g.policy_name || g.policy_id);
  }
  useEffect(()=>{
    let current=true;
    setError("");
    api("POST","privileged-activity",{id:profile.id,direction:"update-explanation"}).then(x=>{
      if(current)setExplanation(x);
    }).catch(e=>{if(current)setError(e.message);});
    return ()=>{current=false;};
  },[api,profile.id,attempt]);
  const label=path=>path.split(".").pop().replace(/([a-z])([A-Z])/g,"$1 $2").replace(/^./,v=>v.toUpperCase());
  return <section><div className="sec">Latest update</div>
    {!explanation && !error && <Pending>Looking up the recorded update…</Pending>}
    {error && <p role="alert">{error} <button className="btn ghost" onClick={()=>setAttempt(x=>x+1)}>Retry</button></p>}
    {explanation && <><span className="kind">{explanation.source}</span> {dateText(explanation.at)}
      {explanation.source==="Inventory scan" && <p>Compass checked this profile during the inventory scan.</p>}
      {explanation.source==="OCI Audit" && !explanation.events.length && <p>No matching Audit details were available for this timestamp.</p>}
      {explanation.events.map((e,i)=><div className="it" key={i}><b>{e.operation}</b> · {e.name || profile.name}
        {e.actor && <div className="mute">Recorded actor · {e.actor}</div>}
        {e.changes.length ? <ul>{e.changes.map(c=><li key={c.field} title={c.field}>{label(c.field)}
          {"before" in c ? <> · {String(c.before ?? "Unset")} → {String(c.after ?? "Unset")}</> : " changed"}</li>)}</ul> :
          <p className="mute">OCI Audit did not provide a field-level difference for this event.</p>}</div>)}</>}
    <GrantHistory key={profile.id} api={api} profile={profile}/>
    {subject.startsWith("ocid1.") && <><div className="sec">Resource change history</div>
      {options.size>1 && <label>History for <select value={target} onChange={e=>setTarget(e.target.value)}>
        {[...options].map(([id,name])=><option key={id} value={id}>{name}</option>)}</select></label>}
      <ResourceTimeline key={target} resource={{id:target}} loadHistory changeOverrides={changeOverrides}/></>}
  </section>;
}

function locationLabel(p) {
  const cross=p.grants.some(g=>g.source==="Cross-tenancy IAM policy" || g.access==="Cross-tenancy policy changed" || (p.kind==="Policy" && /^\s*(admit|endorse)\s/i.test(g.access)));
  return cross ? "Cross-tenancy access" : p.domain || p.region || "Tenancy";
}

function grantDescription(p,g) {
  if (g.access==="Client secret rotation review") return "Checks whether OCI Audit recorded a successful client secret rotation in the last 90 days.";
  if (p.kind==="Audit change") return ({
    "Cross-tenancy policy changed":"Compares the previous and current policy statements for added or removed Admit or Endorse grants.",
    "KMS access policy changed":"Checks which key or vault permissions changed in the IAM policy.",
    "KMS key disabled":"Checks OCI Audit for a successful request to disable an encryption key.",
    "Quota increased":"Compares the previous and current quota to identify an increase.",
    "Service limit increase requested":"Checks OCI Audit for a successfully submitted service limit increase request."
  })[g.access] || "Checks whether a successful quota change removed an existing restriction.";
  if (p.kind==="Compute cost spike") return "Compares this instance’s effective cost on two billing days and flags increases above USD 50.";
  if (p.kind==="Service limit increase") return "Compares the previous and approved values of successful limit increase requests from the past 90 days.";
  if (p.kind==="Policy") return /^\s*(admit|endorse)\s/i.test(g.access) ? "Identifies IAM statements that authorize access across tenancy boundaries." : "Checks for IAM statements that grant tenancy-wide management of resources or policies.";
  if (g.policy_id || /tenancy-wide|Administrators group/i.test(g.access)) return "Traces administrative access through the Administrators group or a group granted tenancy-wide management by policy.";
  return "Checks administrator role assignments in the identity domain, including access inherited through groups.";
}

export function RelatedFindings({api,profile,descriptions={},openOnly=false}) {
  const [expanded,setExpanded]=useState(openOnly);
  const [rows,setRows]=useState([]),[loading,setLoading]=useState(false),[error,setError]=useState("");
  const [attempt,setAttempt]=useState(0);
  const ids=JSON.stringify([...new Set([profile.resource_id || profile.id,...(profile.aliases || [])].filter(Boolean))]);
  useEffect(()=>{
    if (!expanded) return;
    let active=true;
    const found=new Map();
    setLoading(true);setError("");setRows([]);
    async function load(id) {
      let after="";
      do {
        const result=await api("POST","access-findings",{id,after});
        if (!active) return;
        for (const row of result.findings) {
          if (!openOnly || ["OPEN","NEW"].includes(row.status)) found.set(row.key,row);
        }
        setRows([...found.values()].sort((a,b)=>a.key.localeCompare(b.key)));
        after=result.next;
      } while (after && active);
    }
    Promise.allSettled(JSON.parse(ids).map(load)).then(results=>{
      if (!active) return;
      const failed=results.find(result=>result.status==="rejected");
      if (failed) setError(failed.reason.message);
      setLoading(false);
    });
    return ()=>{active=false;};
  },[api,expanded,ids,attempt,openOnly]);
  return <details open={expanded} onToggle={e=>setExpanded(e.currentTarget.open)}><summary>{openOnly ? "Open findings" : "Related findings"}</summary>
    {!openOnly && <p className="mute">Matches this item and its known identifiers to findings reported by configuration rules.</p>}
    {loading && <p role="status">Loading findings…</p>}
    {error && <p role="alert">{rows.length ? "Some related findings may be missing. " : ""}{error}{" "}
      <button className="btn ghost" onClick={()=>setAttempt(value=>value+1)}>Retry</button></p>}
    {!rows.length && !loading && !error && <p>{openOnly ? "No open findings recorded for this OCID." : "No findings for this item."}</p>}
    {rows.map(f=><p key={f.key}><a className="compass-link" href={"#finding="+encodeURIComponent(f.key)} target="_blank" rel="noreferrer">{f.metadata.rule_id} · {f.metadata.rule_name || "Finding details"}</a> · {f.status}
      {descriptions[f.metadata.rule_id] && <small className="mute" style={{display:"block"}}>{descriptions[f.metadata.rule_id]}</small>}
      <br/><OcidText value={f.key.split("|").slice(2).join("|")}/> <OcidText value={f.metadata.message}/></p>)}
  </details>;
}

function Prices({api}) {
  const [prices,setPrices]=useState(null),[query,setQuery]=useState(""),[error,setError]=useState("");
  return <details onToggle={e=>{if(e.currentTarget.open && !prices)api("GET","risk-prices").then(setPrices).catch(e=>setError(e.message));}}>
    <summary>OCI public compute prices (USD)</summary>{error && <p role="alert">{error}</p>}
    {prices && <><p>Pay-as-you-go rates as of {prices.as_of}. <a href="https://www.oracle.com/cloud/price-list/" target="_blank" rel="noreferrer">Oracle price list</a></p>
      <input aria-label="Find a compute price" placeholder="Search shape or SKU" value={query} onChange={e=>setQuery(e.target.value)}/>
      <div style={{maxHeight:230,overflow:"auto"}}><ResizableTable layout="prices" className="dt"><thead><tr><th>Service</th><th>SKU</th><th>Price</th></tr></thead><tbody>{prices.rates.filter(r=>(r.name+r.sku).toLowerCase().includes(query.toLowerCase())).map(r=><tr key={r.sku}><td>{r.name}</td><td>{r.sku}</td><td>USD {r.usd} / {r.unit}</td></tr>)}</tbody></ResizableTable></div></>}
    </details>;
}

export function PrivilegedAccess({api,Table,Drawer,ResourceTimeline,changeOverrides,search="",initialStatus="All",linkedId,savedView,onClearSearch,searchFilters}) {
  const [descriptions,setDescriptions]=useState({});
  const [records,setRecords]=useState(null),[error,setError]=useState("");
  const accessIndex=useMemo(()=>indexAccess(records || []),[records]);
  const [linkPage,setLinkPage]=useState(0);
  const [section,setSection]=useState("All items"),[tenancy,setTenancy]=useState("");
  const [priorityFilter,setPriorityFilter]=useState("");
  const [regions,setRegions]=useState([]),[region,setRegion]=useState(""),[day,setDay]=useState(()=>new Date().toISOString().slice(0,10)),[query,setQuery]=useState(null);
  const [selected,setSelected]=useState(null),[direction,setDirection]=useState("actor");
  const [events,setEvents]=useState([]),[eventsReady,setEventsReady]=useState(false),[statusFilter,setStatusFilter]=useState(initialStatus),[reviewReady,setReviewReady]=useState(false);
  const [reviews,setReviews]=useState({}),[until,setUntil]=useState(""),[reviewError,setReviewError]=useState(""),[now,setNow]=useState(Date.now());
  const [comment,setComment]=useState("");
  const [reviewer,setReviewer]=useState(false),[saved,setSaved]=useState("");
  useEffect(()=>{
    let active=true;
    const fail=e=>{if(active)setError(e.message);};
    function refreshInventory() {
      api("GET","access-identities").then(d=>{if(active)setRecords(d.items);}).catch(fail);
      api("GET","access-events").then(d=>{if(active){setEvents(d.items);setEventsReady(true);}}).catch(fail);
    }
    api("GET","whoami").then(d=>{if(active)setReviewer(d.role==="administrator");}).catch(fail);
    refreshInventory();
    function refreshOnReturn() {
      if (document.visibilityState === "visible") refreshInventory();
    }
    document.addEventListener("visibilitychange",refreshOnReturn);
    api("GET","access-reviews").then(d=>{if(active){setReviews(d.reviews);setReviewReady(true);}}).catch(fail);
    api("GET","access-context").then(d=>{if(active){setRegions(d.regions);setRegion(d.home);setTenancy(d.tenancy_id || "");setDescriptions(d.rule_descriptions || {});}}).catch(fail);
    const timer=setInterval(()=>setNow(Date.now()),10000);
    return ()=>{active=false;clearInterval(timer);document.removeEventListener("visibilitychange",refreshOnReturn);};
  },[api]);
  function granted(p){const r=reviews[p.id];return r?.version===p.version && r?.decision==="grant" && Date.parse(r.until)>now;}
  function rejected(p){const r=reviews[p.id];return r?.version===p.version && r?.decision==="deny";}
  const [openedLink,setOpenedLink]=useState("");
  useEffect(()=>{if(!linkedId||openedLink===linkedId||!records)return;
    const event=events.find(r=>r.id===linkedId) || events.filter(r=>r.resource_id===linkedId).sort((a,b)=>String(b.updated).localeCompare(String(a.updated)))[0];
    const p=records.find(r=>r.id===linkedId) || event;
    if(!p && !eventsReady)return;
    setOpenedLink(linkedId);
    if(p)open(p);else setError("This privileged profile is no longer in the current inventory.");
  },[linkedId,records,openedLink,events,eventsReady]);
  function open(p){setSaved("");setSelected(p);setLinkPage(0);setReviewError("");setUntil("");setComment(reviews[p.id]?.comment || "");setQuery(null);setDirection(["User","Confidential application"].includes(p.kind)?"actor":"target");}
  useEffect(()=>{
    if(selected?.kind!=="User") return;
    let active=true;
    api("POST","access-credentials",{id:selected.id}).then(d=>{if(active)setSelected(p=>({...p,...d}));}).catch(e=>{if(active)setReviewError(e.message);});
    return ()=>{active=false;};
  },[api,selected?.id]);
  async function save(decision){
    try {
      setSaved("");setReviewError("");
      const r=await api("POST","risk-review",{id:selected.id,version:selected.version,revision:reviews[selected.id]?.at,decision,comment,until:decision==="grant"?new Date(until).toISOString():null});
      setReviews(prev=>({...prev,[r.id]:r}));
      setSaved(decision==="grant" ? "Granted until "+dateText(r.until) : "Marked as not allowed.");
    } catch(e){setReviewError(e.message);}
  }
  const allItems=[...(records || []),...events];
  function secretRisk(p){
    if(p.kind!=="Confidential application") return "";
    const stamp=Date.parse(p.secret_rotation?.rotated_at);
    if(!Number.isFinite(stamp)) return "Rotation date not found";
    return now-stamp>=90*86400000 ? "Client secret older than 90 days" : "";
  }
  const kinds=[...new Set(allItems.map(item=>item.kind))].sort();
  const inSection=section==="All items" ? allItems : section==="Client secret risks" ?
    allItems.filter(secretRisk) : allItems.filter(item=>item.kind===section);
  const items=priorityFilter ? inSection.filter(item=>item.priority===priorityFilter) : inSection;
  const clearFilters=()=>{setSection("All items");setPriorityFilter("");setStatusFilter("All");onClearSearch?.();};
  const status=p=>!reviewReady?"Loading…":granted(p)?"Granted":rejected(p)?rejectedTab:"Attention Needed";
  const statusLabel=p=>rejected(p)?"Rejected":status(p);
  const statusClass=p=>granted(p)?"granted":rejected(p)?"rejected":"attention";
  const compartmentPath=p=>p.compartment_path || p.domain_compartment_path || (p.compartment && p.compartment===tenancy ? "/" : "");
  const compartmentName=p=>{
    const path=compartmentPath(p);
    return path==="/" ? "Root compartment" : path.split("/").filter(Boolean).at(-1) || "Unavailable";
  };
  const accessText=p=>p.kind==="Confidential application" ? [...new Set([...(p.application_roles || []).map(role=>role.role), ...(p.oauth_scopes || []), ...p.grants.filter(g=>g.access!=="Client secret rotation review").map(g=>g.access)])].join(" · ") || (p.application_roles ? "No explicit roles or scopes reported" : "Permissions awaiting scan") : p.grants.map(g=>g.access).join(" · ");
  const cols=[{key:"name",label:"Item",w:16,get:p=>p.name+disabledSuffix(p),render:p=>p.name?.startsWith("ocid1.")
    ? <><ResourceOcid id={p.name} region={p.region} short/>{disabledSuffix(p)}</>
    : <button className="activity-feed-open" onClick={()=>open(p)}>{p.name}{disabledSuffix(p)}</button>},
    {key:"priority",label:"Priority",w:8,sort:p=>priorities.length-priorities.indexOf(p.priority),get:p=>p.priority || "",render:p=>p.priority && <span className={"badge "+p.priority}>{priorityName(p.priority)}</span>},
    {key:"kind",label:"Type",w:10,get:p=>p.kind},
    {key:"reason",label:"Access or change",w:17,get:accessText,render:p=><span title={accessText(p)}><OcidText value={accessText(p).length>70 ? accessText(p).slice(0,67)+"…" : accessText(p)}/></span>},
    {key:"created",label:"Created",w:9,sort:p=>Date.parse(p.created) || 0,
      get:p=>p.cost?.day || (Number.isFinite(Date.parse(p.created)) ? new Date(p.created).toLocaleDateString() : "—")},
    {key:"lastUpdated",label:"Last updated",w:11,sort:p=>Date.parse(p.last_updated) || 0,
      get:p=>p.last_updated ? dateText(p.last_updated) : "—"},
    {key:"location",label:"Domain or region",w:10,get:locationLabel,render:p=><OcidText value={locationLabel(p)}/>},
    {key:"compartment",label:"Compartment",w:8,get:compartmentName,
      render:p=><span title={compartmentPath(p) || compartmentName(p)}>{compartmentName(p)}</span>},
    {key:"status",label:"Review status",w:11,get:statusLabel,render:p=><span className={"access-state "+statusClass(p)}>{statusLabel(p)}</span>}];
  const review=selected && reviews[selected.id];
  const linked=useMemo(()=>Array.from(accessIndex.linked.get(selected?.id)?.values() || []),[accessIndex,selected?.id]);
  function grantLink(id,label) {
    const item=accessIndex.byId.get(id);
    return item && item.id!==selected.id && <button type="button" className="activity-feed-open" onClick={()=>open(item)}>{label} · {item.name}</button>;
  }
  function policyId(g){return g.policy_id || g.source.split("/").find(v=>v.startsWith("ocid1.policy.")) || (selected.kind==="Policy" ? selected.id : null);}
  function grantSource(g) {
    if(g.source_label) return g.source_label;
    const ids=new Set(g.source.split("/"));
    const names=(records || []).filter(p=>p.id!==selected.id && [p.id,...(p.aliases || [])].some(id=>ids.has(id))).map(p=>p.kind+" · "+p.name);
    return names.length ? names.join(" → ") : /^[a-f0-9]{32}$/i.test(g.source) ? "Assignment in "+(selected.domain || "the identity domain") : g.source;
  }
  return <section className="privileged-view"><h2>Privileged Access</h2>{error && <p role="alert">{error}</p>}
    <details className="card"><summary>What gets flagged?</summary><ul>
      <li>Identity domain administrators, confidential applications with verified administrative roles, and tenancy-wide administrators or policy managers.</li>
      <li>Privileged application secrets with a missing rotation date or a confirmed rotation more than 90 days ago.</li>
      <li>Policies that admit or endorse cross-tenancy access.</li>
      <li>Successful Audit changes in the past 30 days: a KMS key was disabled, KMS or cross-tenancy access changed, a quota increased or a restriction was removed, or a service limit increase was requested.</li>
      <li>Successful service limit increases requested in the past 90 days, with previous and approved values.</li>
    </ul></details>
    <div className="scope"><label>Show <select aria-label="Privileged Access view" value={section} onChange={e=>setSection(e.target.value)}>
      {["All items",...kinds,"Client secret risks"].map(kind=><option key={kind}>{kind}</option>)}</select></label>
      <label>Priority <select value={priorityFilter} onChange={e=>setPriorityFilter(e.target.value)}>
        <option value="">All priorities</option>{priorities.map(level=><option key={level} value={level}>{priorityName(level)}</option>)}
      </select></label>
      {section!=="All items" && <span className="access-state attention">{section}</span>}
      {(section!=="All items" || priorityFilter || statusFilter!=="All" || search) && <button className="btn ghost" onClick={clearFilters}>Clear all</button>}
    </div>
    {(!records || !eventsReady || !reviewReady) ? <p role="status">{error ? "Review counts incomplete" : "Loading review counts…"}</p> : <div className="access-switch" aria-label="Review status">{["All","Attention Needed","Granted",rejectedTab].map(s=><button type="button" aria-pressed={statusFilter===s} onClick={()=>setStatusFilter(s)} key={s}>{s} <b>{items.filter(p=>s==="All" || status(p)===s).length}</b></button>)}</div>}
    <Table extraFilters={searchFilters} savedView={savedView && {...savedView,values:{...savedView.values,section,priorityFilter,statusFilter},apply:v=>{
      savedView.apply(v);setSection(v.section||"All items");setPriorityFilter(v.priorityFilter||"");setStatusFilter(v.statusFilter||"All");}}} rows={items.filter(p=>statusFilter==="All" || status(p)===statusFilter)}
      defaultSort={{key:"lastUpdated",dir:-1}} cols={cols} q={search} onRow={open} loading={(!records || !eventsReady || !reviewReady) && !error}
      rowText={p=>[p.resource_id,p.id,p.compartment,compartmentPath(p),p.domain,p.actor].filter(Boolean).join(" ")} />
    {selected && <Drawer wide dismissOutside onClose={()=>setSelected(null)}>
    <h2><OcidText value={selected.name}/>{disabledSuffix(selected)}</h2><p>{selected.kind} · <strong>{statusLabel(selected)}</strong></p>
    <ResourceOcid id={selected.resource_id || selected.id} name={selected.name} region={selected.region}/>{selected.domain_id ? <dl className="grant-policy">
      <dt>Identity domain</dt><dd>{selected.domain || "Unavailable"} · {selected.region || "Region unavailable"}</dd>
      <dt>Domain OCID</dt><dd><ResourceOcid id={selected.domain_id} name={selected.domain} region={selected.region}/></dd>
      <dt>Domain compartment</dt><dd>{selected.compartment && selected.compartment===tenancy ? "Root compartment" : selected.domain_compartment_path || ""}
        {selected.compartment ? <div><ResourceOcid id={selected.compartment} name={selected.domain_compartment_path?.split("/").filter(Boolean).at(-1)} region={selected.region}/></div> : "Unavailable"}</dd>
    </dl> : <p><OcidText value={[locationLabel(selected),selected.region,selected.compartment].filter((v,i,a)=>v && a.indexOf(v)===i).join(" · ")}/></p>}
    <p>Created {dateText(selected.created)} · Last updated {dateText(selected.last_updated)}
      {selected.priority && <> · <span className={"badge "+selected.priority}>{priorityName(selected.priority)}</span></>}</p>
    {selected.last_checked && <p className="mute">Last checked by scan · {dateText(selected.last_checked)}</p>}
    {selected.last_checked && <ProfileHistory key={selected.id} api={api} profile={selected} ResourceTimeline={ResourceTimeline} changeOverrides={changeOverrides}/>}
    {selected.actor && <p>Changed by <OcidText value={selected.actor}/></p>}
    {selected.kind==="Confidential application" && <div className="card"><strong>Client secret</strong><p>{secretRisk(selected) || "Rotated within 90 days"}</p>
      {selected.secret_rotation && <p>Last confirmed rotation · {dateText(selected.secret_rotation.rotated_at)} · OCI Audit</p>}</div>}
    {selected.kind==="Confidential application" && <details open><summary>Application permissions</summary>
      <dl className="grant-policy"><dt>Assigned application roles</dt><dd>{selected.application_roles?.length ? <ul>{selected.application_roles.map((r,i)=><li key={i}>{r.role}{r.application && " · "+r.application}</li>)}</ul> : selected.application_roles ? "None reported" : "Awaiting scan"}</dd>
      <dt>Allowed OAuth scopes</dt><dd>{selected.oauth_scopes?.join(", ") || (selected.oauth_scopes ? "None explicitly listed" : "Awaiting scan")}</dd>
      {selected.scope_trust && <><dt>Scope trust</dt><dd>{selected.scope_trust}</dd></>}</dl></details>}
    {tenancy && <p>Source tenancy <ResourceOcid id={tenancy} short/></p>}
    {["Policy","Group"].includes(selected.kind) && <details key={selected.id+"-links"} open><summary>Who is linked to this {selected.kind.toLowerCase()}? ({linked.length})</summary>
      <p className="mute">Recorded privileged grants in Compass. Policy conditions apply to each request.</p>
      {locationLabel(selected)==="Cross-tenancy access" && <p>Local policy evidence only. Remote access is unverified.</p>}
      {!linked.length && <p>No linked privileged identities in the collected grants.</p>}
      <ul>{linked.slice(linkPage*25,(linkPage+1)*25).map(item=><li key={item.id}>{grantLink(item.id,item.kind)}</li>)}</ul>
      {linked.length>25 && <div className="scope"><button className="btn ghost" disabled={!linkPage} onClick={()=>setLinkPage(linkPage-1)}>Previous</button>
        <span>{linkPage*25+1}–{Math.min(linkPage*25+25,linked.length)} of {linked.length}</span>
        <button className="btn ghost" disabled={(linkPage+1)*25>=linked.length} onClick={()=>setLinkPage(linkPage+1)}>Next</button></div>}</details>}
    <details open><summary>Access or change</summary><ul>{selected.grants.map((g,i)=><li key={i}><OcidText value={g.access}/><p className="mute">{grantDescription(selected,g)}</p><div><OcidText value={grantSource(g)}/></div>
      {g.group_ocid && <p>Group OCID <ResourceOcid id={g.group_ocid} region={selected.region} short/></p>}
      <div className="scope">{grantLink(g.group_ocid,"View group")}{grantLink(g.policy_id,"View policy")}</div>
      {g.role_id && <details><summary>Role identifier</summary><code>{g.role_id}</code></details>}
      {policyId(g) && <dl className="grant-policy"><dt>Granting policy{g.policy_name ? " · "+g.policy_name : ""}</dt>
        {g.policy_statements?.map(statement=><dd key={statement}><code>{statement}</code></dd>)}
        <dd>Policy OCID <ResourceOcid id={policyId(g)} name={g.policy_name} region={selected.region}/></dd>
        {(g.policy_tenancy_id || tenancy) && <dd>Policy tenancy <ResourceOcid id={g.policy_tenancy_id || tenancy} short/></dd>}</dl>}</li>)}</ul></details>
    {selected.evidence?.map((d,i)=><p key={i}><strong>{d.field}</strong> <OcidText value={JSON.stringify(d.previous)}/> → <OcidText value={JSON.stringify(d.current)}/></p>)}
    {selected.cost && <><p>USD {selected.cost.previous.toFixed(2)} ({selected.cost.previous_day} UTC) → USD {selected.cost.current.toFixed(2)} ({selected.cost.day} UTC). Increase: USD {selected.cost.increase.toFixed(2)}.</p><Prices api={api}/></>}
    <RelatedFindings key={selected.id} api={api} profile={selected} descriptions={descriptions}/>
    <details><summary>Admin review</summary>{review && <p><OcidText value={review.by}/> · {dateText(review.at)} · {review.decision==="deny"?"Not allowed":"Allowed until "+dateText(review.until)}{review.version!==selected.version?" · Access changed since review":""}</p>}
    {review?.comment && <p className="review-comment"><strong>Saved comment</strong><br/>{review.comment}</p>}
    {reviewer ? <><label>Allow until (local time) <input type="datetime-local" value={until} onChange={e=>setUntil(e.target.value)}/></label>
    <label className="review-comment-field">Review comment <textarea rows={3} maxLength={2000} value={comment} onChange={e=>setComment(e.target.value)}/></label>
    <div className="scope"><ActionButton className="btn" working="Saving grant..." disabled={!reviewReady} onClick={()=>{if (!until || !(Date.parse(until)>Date.now())) {setSaved("");setReviewError("Select a future local date and time.");return;} return save("grant");}}>Grant until selected time</ActionButton>
    <ActionButton className="btn ghost" disabled={!reviewReady} onClick={()=>save("deny")}>Mark not allowed</ActionButton></div>
    </> : <p className="mute">An administrator can grant or reject this access.</p>}
    {saved && <p role="status">{saved}</p>}
    <p className="mute">This review is recorded in Compass. OCI permissions are managed separately.</p>
    {reviewError && <p role="alert">{reviewError}</p>}</details>
    {selected.kind==="User" && <details><summary>Credential dates</summary>
    {selected.credential_note && <p><OcidText value={selected.credential_note}/></p>}
    {(selected.credentials || []).map((c,i)=><p key={i}>{c.kind} · Created {dateText(c.created)} · Last updated {dateText(c.updated)}</p>)}
    {!selected.credentials?.length && <p>No credential dates reported by the scan.</p>}</details>}
    <details><summary>Audit activity</summary><div className="scope">{[["actor","Actions performed"],["target","Changes to this profile"],...(["User","Confidential application"].includes(selected.kind)?[["credentials","Credential history"]]:[])].map(([key,label])=><span className="audit-help" key={key}><button className="btn ghost" aria-describedby={"audit-help-"+key} aria-pressed={direction===key} onClick={()=>setDirection(key)}>{label}</button><span role="tooltip" id={"audit-help-"+key}>{activityHelp[key]}</span></span>)}</div>
    {direction==="credentials" && <p>Look for credential creation, reset and rotation operations. Each row shows the recorded time. Check the response to see whether the request succeeded.</p>}
    <div className="scope"><label>UTC day <input type="date" value={day} onChange={e=>setDay(e.target.value)}/></label>
    <label>Region <select value={region} onChange={e=>setRegion(e.target.value)}>{regions.map(r=><option key={r}>{r}</option>)}</select></label>
    <button className="btn" disabled={!region||!day} onClick={()=>setQuery({live:true,region,day})}>Search OCI Audit</button>
    {query && <button className="btn ghost" onClick={()=>setQuery(null)}>Show retained activity</button>}</div>
    {query && <p>{query.day} UTC · {query.region}</p>}
    <History query={query} key={selected.id+direction} api={api} profile={selected} direction={direction}/></details></Drawer>}
  </section>;
}

