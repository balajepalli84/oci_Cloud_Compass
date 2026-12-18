import ResizableTable from "./ResizableTable.jsx";
import React, { useEffect, useMemo, useState } from "react";
import ResourceOcid from "./ResourceOcid.jsx";
import { Pending } from "./ActionButton.jsx";
import { TimelinePicker } from "./TimelineBrowser.jsx";
import { RelatedFindings } from "./PrivilegedAccess.jsx";
import { ResourceTracker } from "./Operations.jsx";
import catalog from "../../function/guard/advisory_catalog.json";

export const advisoryRules = catalog.filter(rule=>!rule.cis && !rule.configuration_rule);
const byId = new Map(advisoryRules.map(rule => [rule.id, rule]));
const sources = ["certificates", "native"];
const savingsLabel = "Estimated monthly savings";

const categories = ["All", "Cost", "Operational excellence", "Performance", "Availability", "Service limits"];
const ruleName = rule => rule.category + " - " + rule.title;
const compartment = row => row.compartment?.trim() || row.compartment_id || "Root";

function guidance(rule) {
  const base = "https://docs.oracle.com/en-us/iaas/Content/";
  if (rule.id === "lb-direct-certificate") return base + "Balance/Tasks/managingcertificates.htm";
  if (rule.source === "OCI Limits") return base + "General/service-limits/overview.htm";

  return base + "CloudAdvisor/Concepts/" + ({Cost:"recommendations-costmanagement.htm",
    Availability:"recommendations-highavailability.htm", "Operational excellence":"recommendations-costmanagement.htm",
    Performance:"recommendations-performance.htm"}[rule.category] || "view-recommendations.htm");
}

export function AdvisoryRules({ api, RuleRow }) {
  const [rules, setRules] = useState([]);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const [issues,setIssues] = useState(null);
  const [diagnosticError,setDiagnosticError] = useState("");
  const [showDiagnostics,setShowDiagnostics] = useState(false);
  const [refresh,setRefresh] = useState(0);
  useEffect(()=>{
    if (!showDiagnostics) return;
    const controller = new AbortController();
    setDiagnosticError(""); setIssues(null);
    api("GET","advisory-rules?diagnostics=1",undefined,controller.signal)
      .then(data=>{if(!controller.signal.aborted)setIssues(data.issues);})
      .catch(e=>{if(!controller.signal.aborted)setDiagnosticError(e.message);});
    return ()=>controller.abort();
  },[api,refresh,showDiagnostics]);
  useEffect(() => {
    let active = true;
    api("GET", "advisory-rules").then(data => { if (active) setRules(data.rules); })
      .catch(e => { if (active) setError(e.message); });
    return () => { active = false; };
  }, [api]);
  async function toggle(rule) {
    setSaving(true); setError("");
    try {
      const data = await api("PUT", "advisory-rules", {id:rule.id, enabled:!rule.enabled});
      setRules(data.rules); setRefresh(n=>n+1);
    } catch (e) { setError(e.message); }
    finally { setSaving(false); }
  }
  return <div>{error && <p role="alert">{error}</p>}
    {!rules.length && !error && <Pending>Loading advisory rules…</Pending>}
    <details onToggle={e=>setShowDiagnostics(e.currentTarget.open)}><summary>Scan diagnostics{issues ? " ("+issues.length+")" : ""}</summary>
      {diagnosticError ? <p role="alert">{diagnosticError}</p> : issues === null ? <Pending>Checking scan reports…</Pending> :
        issues.length ? <ul>{issues.map(message=><li key={message}>{message}</li>)}</ul> : <p>No scan issues reported.</p>}
      <button className="btn ghost sm" onClick={()=>setRefresh(n=>n+1)}>Refresh diagnostics</button>
    </details>
    <div className="rulelist">{rules.filter(state=>byId.has(state.id)).map(state => {
      const rule = byId.get(state.id);
      return <RuleRow key={rule.id} id={rule.id} name={ruleName(rule)} kind="Advisory" on={state.enabled}
        onToggle={()=>toggle(state)} disabled={saving} toggleTitle={state.enabled ? "Disable advisory rule" : "Enable advisory rule"}>
        <dl className="grant-policy"><dt>What it checks</dt><dd>{rule.check}</dd>
          <dt>Why it matters</dt><dd>{rule.why}</dd><dt>Recommended action</dt><dd>{rule.action}</dd></dl>
      </RuleRow>;
    })}</div></div>;
}

function typeOf(row) {
  return row.resource_type || (row.rule_id === "lb-direct-certificate" ? "Load balancer" : row.id?.split(".")[1]) || "";
}

const columns = [
  {key:"name",label:"Name",w:25,get:r=>ruleName(byId.get(r.rule_id))},
  {key:"resource",label:"Resource",w:18,get:r=>r.name || r.id},
  {key:"ocid",label:"OCID",w:12,get:r=>r.id,render:r=><ResourceOcid short showName={false} id={r.id} region={r.region}/>},
  {key:"type",label:"Resource type",w:11,get:typeOf},
  {key:"compartment",label:"Compartment",w:12,get:compartment,
    render:r=>compartment(r).startsWith("ocid1.") ? <ResourceOcid id={compartment(r)} short region={r.region}/> : compartment(r)},
  {key:"region",label:"Region",w:11,get:r=>r.region},
  {key:"savings",label:"Monthly savings",w:11,get:r=>r.facts?.[savingsLabel] || "",render:r=>r.facts?.[savingsLabel] || "—"}
];

function PrivilegedLinks({api, id, actors}) {
  const [links,setLinks] = useState([]);
  const [error,setError] = useState("");
  const [busy,setBusy] = useState(true);
  const [attempt,setAttempt] = useState(0);
  useEffect(()=>{
    const controller = new AbortController();
    async function load() {
      const ids = JSON.parse(actors);
      const found = new Map();
      setBusy(true); setError("");
      for (let i=0; i < Math.max(1, ids.length); i+=12) {
        const query = new URLSearchParams({related:id});
        ids.slice(i,i+12).forEach(actor=>query.append("actor",actor));
        const result = await api("GET","advisory-findings?"+query,undefined,controller.signal);
        if (controller.signal.aborted) return;
        for (const r of result.items) found.set(JSON.stringify([r.profile || r.event,r.reason,r.actor]),r);
      }
      setLinks([...found.values()]);
    }
    load().catch(e=>{if (!controller.signal.aborted) setError(e.message);})
      .finally(()=>{if (!controller.signal.aborted) setBusy(false);});
    return ()=>controller.abort();
  },[api,id,actors,attempt]);
  return <section><div className="sec">Privileged Access</div>
    {busy && <Pending>Checking access records…</Pending>}
    {error && <p role="alert">{error} <button className="btn ghost sm" onClick={()=>setAttempt(a=>a+1)}>Retry</button></p>}
    {!busy && !error && !links.length && <p className="mute">No Privileged Access record matches this OCID or the Audit actors shown.</p>}
    {links.map(r=><p key={JSON.stringify([r.profile || r.event,r.reason,r.actor])}>
      <a className="compass-link" target="_blank" rel="noreferrer" href={"#"+new URLSearchParams(r.event ? {"access-event":r.event} : {profile:r.profile})}>{r.name}</a>
      {" · "}{r.kind}<small className="scope">{r.reason}</small></p>)}
  </section>;
}

function AdvisoryDetail({row, api, Drawer, ResourceTimeline, indexed, changeOverrides, onActivity, onChange,
  trackers, onTrackerChanged, onResource, review, onReviewed, onClose}) {
  const [editing,setEditing] = useState(false);
  const [reason,setReason] = useState("");
  const [saving,setSaving] = useState(false);
  const [reviewError,setReviewError] = useState("");
  async function saveReview() {
    setSaving(true);setReviewError("");
    try {
      const result=await api("POST","advisory-findings",{rule:row.rule_id,resource:row.id || row.keyId,
        state:review ? "Active" : "Suppressed",reason:reason.trim()});
      onReviewed(result.key,result.review);onClose();
    } catch (error) {setReviewError(error.message);setSaving(false);}
  }
  const rule = byId.get(row.rule_id);
  const [actors,setActors] = useState("[]");
  const resource = useMemo(()=>({id:row.id, name:row.name, resource_type:typeOf(row), region:row.region}),[row]);
  const hasOcid = row.id?.startsWith("ocid1.");
  const facts = Object.entries(row.facts || {}).filter(([label])=>label!==savingsLabel);
  const evidence = row.evidence && row.evidence !== rule.why && !row.evidence.startsWith("OCI Cloud Advisor reports a pending recommendation");
  return <Drawer wide dismissOutside onClose={onClose}>
    <h2>{ruleName(rule)}</h2><p className="mute">{[row.name,typeOf(row),row.region].filter(Boolean).join(" · ")}</p>
    <div className="resource-ocid-line"><ResourceOcid id={row.id} name={row.name} region={row.region}/></div>
    {hasOcid && indexed && onResource && <button className="btn ghost sm" onClick={()=>{onClose();onResource(row.id);}}>View in Resources</button>}
    <div className="sec">Advisory finding</div><p>{rule.check}</p>
    <div className="row"><strong>{review ? "Suppressed" : "Active"}</strong>
      {!editing && <button className="btn ghost sm" onClick={()=>review ? saveReview() : setEditing(true)} disabled={saving}>
        {review ? "Restore to active" : "Suppress finding"}</button>}</div>
    {review && <p>{review.reason} · {review.by} · {new Date(review.at).toLocaleString()}</p>}
    {editing && <form onSubmit={e=>{e.preventDefault();saveReview();}}>
      <label>Suppression reason <input required maxLength={1000} value={reason} onChange={e=>setReason(e.target.value)} /></label>
      <button className="btn" disabled={saving || !reason.trim()}>Save suppression</button>
      <button type="button" className="btn ghost" disabled={saving} onClick={()=>setEditing(false)}>Cancel</button></form>}
    {reviewError && <p role="alert">{reviewError}</p>}
    <dl className="grant-policy">
      <dt>Compartment</dt><dd>{row.compartment_id || row.compartment?.startsWith("ocid1.") ? <ResourceOcid id={row.compartment_id || row.compartment} name={row.compartment} region={row.region}/> : compartment(row)}</dd>
      <dt>Source</dt><dd>{rule.source}</dd>
      {row.observed && <><dt>Last observed</dt><dd>{new Date(row.observed).toLocaleString()}</dd></>}
      {row.facts?.[savingsLabel] && <><dt>Estimated monthly savings</dt><dd>{row.facts[savingsLabel]} · OCI Cloud Advisor estimate</dd></>}
      {facts.map(([label,value])=><React.Fragment key={label}><dt>{label}</dt><dd>{value}</dd></React.Fragment>)}
    </dl>
    {row.attachments?.length > 0 && <><div className="sec">Affected attachments ({row.attachments.length})</div>
      <ResizableTable layout="attachments" className="dt"><thead><tr><th>Type</th><th>Name</th><th>Certificate</th></tr></thead>
      <tbody>{row.attachments.map(a=><tr key={JSON.stringify([a.kind,a.name])}><td>{a.kind}</td><td>{a.name}</td><td>{a.certificate}</td></tr>)}</tbody></ResizableTable></>}
    <div className="sec">Why this was flagged</div><p>{rule.why}</p>{evidence && <p>{row.evidence}</p>}
    <div className="sec">Recommended action</div><p>{rule.action}</p>
    <a className="compass-link" href={guidance(rule)} target="_blank" rel="noreferrer">{row.attachments ? "Load balancer certificate management" : "Oracle guidance"} ↗</a>
    {hasOcid && <>
      {trackers && <ResourceTracker resourceId={row.id} resourceName={row.name} tracker={trackers[row.id]} api={api} onChanged={onTrackerChanged}/>}
      {indexed && <RelatedFindings api={api} profile={resource} openOnly/>}
      <PrivilegedLinks id={row.id} api={api} actors={actors}/>
      {indexed ? <ResourceTimeline resource={resource} loadHistory changeOverrides={changeOverrides} heading="Audit activity and configuration changes"
        onActors={setActors} onActivity={a=>{onClose();onActivity(a);}} onChange={c=>{onClose();onChange(c);}}/> :
        <p className="mute">Indexed findings and resource history are unavailable in this deployment.</p>}
    </>}
  </Drawer>;
}

export function CloudAdvisor({api, Table, search="", savedView, ...detailProps}) {
  const [id,setId] = useState("");
  const [ruleStates,setRuleStates] = useState(null);
  const [rows,setRows] = useState([]);
  const [category,setCategory] = useState("All");
  const [status,setStatus] = useState("Active");
  const [reviews,setReviews] = useState(null);
  const [failed,setFailed] = useState(false);
  const [unavailable,setUnavailable] = useState([]);
  const [busy,setBusy] = useState(true);
  const [attempt,setAttempt] = useState(0);
  const [detail,setDetail] = useState(null);
  useEffect(()=>{
    const controller = new AbortController();
    const {signal} = controller;
    setRows([]); setReviews(null); setFailed(false); setUnavailable([]); setBusy(true);
    async function load(source) {
      let cursor = "";
      const visited = new Set();
      do {
        if (visited.has(cursor)) throw Error("The advisory inventory could not advance.");
        visited.add(cursor);
        const query = new URLSearchParams({rule:"all",source,page:cursor});
        const data = await api("GET","advisory-findings?"+query,undefined,signal);
        if (signal.aborted) return;
        if (!Array.isArray(data.items)) throw Error("The advisory inventory could not be read.");
        if (data.rule_ids) {
          const enabled = new Set(data.rule_ids);
          setRuleStates(enabled);
          setId(previous=>enabled.has(previous) ? previous : "");
        }
        if (data.unavailable?.length) setUnavailable(old=>old.concat(data.unavailable));
        const entries = data.items.filter(r=>byId.has(r.rule_id)).map(r=>({...r,keyId:r.key,key:r.rule_id+"|"+(r.id || r.key)}));
        setRows(old=>old.concat(entries));

        cursor = data.next || "";
      } while (cursor && !signal.aborted);
    }
    const readReviews = api("GET","advisory-findings?reviews=1",undefined,signal)
      .then(data=>{
        if (!data.items || typeof data.items !== "object" || Array.isArray(data.items)) throw Error("Unable to read advisory reviews.");
        if (!signal.aborted) setReviews(data.items);
      });
    Promise.allSettled([...sources.map(load),readReviews]).then(results=>{
      if (!signal.aborted) {setFailed(results.some(result=>result.status==="rejected"));setBusy(false);}
    });
    return ()=>controller.abort();
  },[api,attempt]);
  const listed = useMemo(()=>{
    const unique = new Map();
    if (reviews) for (const row of rows) {
      if (category !== "All" && byId.get(row.rule_id).category !== category) continue;
      if (id && row.rule_id !== id) continue;
      if (Boolean(reviews[row.key]) === (status === "Suppressed")) unique.set(row.key,row);
    }
    return [...unique.values()];
  },[rows,reviews,category,id,status]);
  const options = [{value:"",label:"All advisory rules"},...advisoryRules
    .filter(r=>(category==="All" || r.category===category) && (!ruleStates || ruleStates.has(r.id)))
    .map(r=>({value:r.id,label:ruleName(r),keywords:r.id})).sort((a,b)=>a.label.localeCompare(b.label))];
  const view = savedView && {...savedView,values:{...savedView.values,advisoryRule:id,advisoryCategory:category,advisoryStatus:status},apply:v=>{
    const group=categories.includes(v.advisoryCategory) ? v.advisoryCategory : "All";
    const rule=byId.get(v.advisoryRule);
    setCategory(group);setStatus(v.advisoryStatus==="Suppressed" ? "Suppressed" : "Active");
    setId(rule && (group==="All" || rule.category===group) && (!ruleStates || ruleStates.has(rule.id)) ? rule.id : "");
    savedView.apply(v);
  }};
  function reviewed(key,review) {
    setReviews(old=>{const updated={...old};if(review) updated[key]=review;else delete updated[key];return updated;});
  }
  return <section><h2>Cloud Advisor</h2>
    <div className="view-toggle" role="group" aria-label="Advisory category">{categories.map(group=>
      <button key={group} aria-pressed={category===group} onClick={()=>{setCategory(group);setId("");}}>{group}</button>)}</div>
    <div className="advisor-filters"><TimelinePicker label="Advisory rule" value={id} options={options} onChange={setId} searchPlaceholder="Search advisory rules…"/>
      {busy && <Pending>Loading advisory findings…</Pending>}</div>
    <div className="view-toggle" role="group" aria-label="Advisory status">{["Active","Suppressed"].map(value=>
      <button key={value} aria-pressed={status===value} onClick={()=>setStatus(value)}>{value}</button>)}</div>
    {failed && <p role="alert">Some findings could not be loaded. <button className="btn ghost sm" onClick={()=>setAttempt(n=>n+1)}>Retry</button></p>}
    <Table savedView={view} cols={columns} rows={listed} q={search} exportName="Cloud Advisor" onRow={setDetail}
      scope={JSON.stringify([category,id,status])} loading={busy} historyError={failed}
      empty={busy ? "Loading findings…" : failed ? "Search is incomplete." : unavailable.includes(id) ? "OCI Cloud Advisor did not supply this recommendation for the tenancy." : "No matching "+status.toLowerCase()+" advisory findings."}/>
    {detail && <AdvisoryDetail key={detail.key} row={detail} api={api} {...detailProps} review={reviews?.[detail.key]}
      onReviewed={reviewed} onClose={()=>setDetail(null)}/>}
  </section>;
}
