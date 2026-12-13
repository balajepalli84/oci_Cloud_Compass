import React, { useEffect, useMemo, useState } from "react";
import ResourceOcid from "./ResourceOcid.jsx";
import { Pending } from "./ActionButton.jsx";
import { TimelinePicker } from "./TimelineBrowser.jsx";
import { RelatedFindings } from "./PrivilegedAccess.jsx";
import { ResourceTracker } from "./Operations.jsx";
import catalog from "../../function/guard/advisory_catalog.json";

const byId = new Map(catalog.map(rule => [rule.id, rule]));
const sources = ["certificates", "security", "native"];
const savingsLabel = "Estimated monthly savings";

function guidance(rule) {
  const base = "https://docs.oracle.com/en-us/iaas/Content/";
  if (rule.id === "lb-direct-certificate") return base + "Balance/Tasks/managingcertificates.htm";
  if (rule.source === "OCI Limits") return base + "General/service-limits/overview.htm";
  if (rule.cis) return base + "Security/Reference/configuration_security.htm";
  return base + "CloudAdvisor/Concepts/" + ({Cost:"recommendations-costmanagement.htm",
    Performance:"recommendations-performance.htm"}[rule.category] || "view-recommendations.htm");
}

export function AdvisoryRules({ api, RuleRow }) {
  const [rules, setRules] = useState([]);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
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
      setRules(data.rules);
    } catch (e) { setError(e.message); }
    finally { setSaving(false); }
  }
  return <div>{error && <p role="alert">{error}</p>}
    {!rules.length && !error && <Pending>Loading advisory rules…</Pending>}
    <div className="rulelist">{rules.map(state => {
      const rule = byId.get(state.id) || state;
      return <RuleRow key={rule.id} id={rule.id} name={rule.title} kind="Advisory" on={state.enabled}
        onToggle={()=>toggle(state)} disabled={saving} toggleTitle={state.enabled ? "Disable advisory rule" : "Enable advisory rule"}>
        <p>{rule.check || rule.title}</p><p>{rule.why}</p>
      </RuleRow>;
    })}</div></div>;
}

function typeOf(row) {
  return row.resource_type || (row.rule_id === "lb-direct-certificate" ? "Load balancer" : row.id?.split(".")[1]) || "";
}

const columns = [
  {key:"name",label:"Name",w:18,get:r=>r.name},
  {key:"ocid",label:"OCID",w:12,get:r=>r.id,render:r=><ResourceOcid short showName={false} id={r.id} region={r.region}/>},
  {key:"rule",label:"Advisory rule",w:25,get:r=>byId.get(r.rule_id)?.title || r.rule_id},
  {key:"type",label:"Resource type",w:11,get:typeOf},
  {key:"compartment",label:"Compartment",w:12,get:r=>r.compartment,
    render:r=>r.compartment?.startsWith("ocid1.") ? <ResourceOcid id={r.compartment} short region={r.region}/> : r.compartment || "—"},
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
  trackers, onTrackerChanged, onResource, onClose}) {
  const rule = byId.get(row.rule_id);
  const [actors,setActors] = useState("[]");
  const resource = useMemo(()=>({id:row.id, name:row.name, resource_type:typeOf(row), region:row.region}),[row]);
  const hasOcid = row.id?.startsWith("ocid1.");
  const facts = Object.entries(row.facts || {}).filter(([label])=>label!==savingsLabel);
  const evidence = row.evidence && row.evidence !== rule.why && !row.evidence.startsWith("OCI Cloud Advisor reports a pending recommendation");
  return <Drawer wide dismissOutside onClose={onClose}>
    <h2>{row.name}</h2><p className="mute">{[typeOf(row),row.region].filter(Boolean).join(" · ")}</p>
    <div className="resource-ocid-line"><ResourceOcid id={row.id} name={row.name} region={row.region}/></div>
    {hasOcid && indexed && onResource && <button className="btn ghost sm" onClick={()=>{onClose();onResource(row.id);}}>View in Resources</button>}
    <div className="sec">Advisory finding</div><strong>{rule.title}</strong><p>{rule.check}</p>
    <dl className="grant-policy">
      {row.compartment && <><dt>Compartment</dt><dd><ResourceOcid id={row.compartment_id || row.compartment} name={row.compartment} region={row.region}/></dd></>}
      <dt>Source</dt><dd>{rule.source}</dd>
      {row.observed && <><dt>Last observed</dt><dd>{new Date(row.observed).toLocaleString()}</dd></>}
      {row.facts?.[savingsLabel] && <><dt>Estimated monthly savings</dt><dd>{row.facts[savingsLabel]} · OCI Cloud Advisor estimate</dd></>}
      {facts.map(([label,value])=><React.Fragment key={label}><dt>{label}</dt><dd>{value}</dd></React.Fragment>)}
    </dl>
    {row.attachments?.length > 0 && <><div className="sec">Affected attachments ({row.attachments.length})</div>
      <table className="dt"><thead><tr><th>Type</th><th>Name</th><th>Certificate</th></tr></thead>
      <tbody>{row.attachments.map(a=><tr key={JSON.stringify([a.kind,a.name])}><td>{a.kind}</td><td>{a.name}</td><td>{a.certificate}</td></tr>)}</tbody></table></>}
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
  const [errors,setErrors] = useState([]);
  const [unavailable,setUnavailable] = useState([]);
  const [busy,setBusy] = useState(true);
  const [attempt,setAttempt] = useState(0);
  const [detail,setDetail] = useState(null);
  useEffect(()=>{
    const controller = new AbortController();
    const {signal} = controller;
    setRows([]); setErrors([]); setUnavailable([]); setBusy(true);
    const warn = messages => {if (!signal.aborted) setErrors(old=>[...new Set([...old,...messages])]);};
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
        const entries = data.items.filter(r=>byId.has(r.rule_id)).map(r=>({...r,key:JSON.stringify([r.rule_id,r.key || r.id])}));
        setRows(old=>old.concat(entries));
        if (data.errors?.length) warn(data.errors);
        cursor = data.next || "";
      } while (cursor && !signal.aborted);
    }
    Promise.all(sources.map(source=>load(source).catch(e=>warn([source+" · "+e.message]))))
      .then(()=>{if (!signal.aborted) setBusy(false);});
    return ()=>controller.abort();
  },[api,attempt]);
  const listed = useMemo(()=>id ? rows.filter(r=>r.rule_id===id) : rows,[id,rows]);
  const options = [{value:"",label:"All advisory rules"},...catalog.filter(r=>!ruleStates || ruleStates.has(r.id))
    .map(r=>({value:r.id,label:r.title,keywords:[r.id,r.category,r.cis || ""].join(" ")})).sort((a,b)=>a.label.localeCompare(b.label))];
  const view = savedView && {...savedView,values:{...savedView.values,advisoryRule:id},apply:v=>{
    setId(byId.has(v.advisoryRule) && (!ruleStates || ruleStates.has(v.advisoryRule)) ? v.advisoryRule : "");savedView.apply(v);
  }};
  return <section><h2>Cloud Advisor</h2>
    <div className="advisor-filters"><TimelinePicker label="Advisory rule" value={id} options={options} onChange={setId} searchPlaceholder="Search advisory rules…"/>
      {busy && <Pending>Loading advisory findings…</Pending>}</div>
    {errors.length > 0 && <details className="err"><summary>Some advisory data is unavailable ({errors.length})</summary>
      <ul>{errors.map(e=><li key={e}>{e}</li>)}</ul><button className="btn ghost sm" onClick={()=>setAttempt(n=>n+1)}>Retry</button></details>}
    <Table savedView={view} cols={columns} rows={listed} q={search} exportName={errors.length ? "Cloud Advisor – available findings" : "Cloud Advisor"} onRow={setDetail}
      scope={id} loading={busy} empty={busy ? "Loading findings…" : unavailable.includes(id) ? "OCI Cloud Advisor did not supply this recommendation for the tenancy." : errors.length ? "No matches in the available results." : "No matching advisory findings."}/>
    {detail && <AdvisoryDetail key={detail.key} row={detail} api={api} {...detailProps} onClose={()=>setDetail(null)}/>}
  </section>;
}
