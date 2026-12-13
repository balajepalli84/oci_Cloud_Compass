import React, { useEffect, useRef, useState } from "react";

import ResourceOcid from "./ResourceOcid.jsx";
import catalog from "../../function/guard/advisory_catalog.json";
import ActionButton from "./ActionButton.jsx";

const guide = "https://docs.oracle.com/en-us/iaas/Content/Balance/Tasks/managingcertificates.htm";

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
    setSaving(true);
    setError("");
    try {
      const data = await api("PUT", "advisory-rules", { id: rule.id, enabled: !rule.enabled });
      setRules(data.rules);
    } catch (e) { setError(e.message); }
    finally { setSaving(false); }
  }
  return <div>{error && <p role="alert">{error}</p>}
    {!rules.length && !error && <p role="status">Loading advisory rules…</p>}
    <div className="rulelist">{rules.map(rule => <RuleRow key={rule.id} id={rule.id} name={rule.title}
      kind="Advisory" on={rule.enabled} onToggle={()=>toggle(rule)} disabled={saving}
      toggleTitle={rule.enabled ? "Disable advisory rule" : "Enable advisory rule"}>
      <p>{rule.category} · {rule.source}</p><p>{rule.why}</p><p>{rule.action}</p>
      {rule.aws && <p>Related AWS Trusted Advisor guidance · {rule.aws}</p>}
    </RuleRow>)}</div></div>;
}

const columns = [
  {key:"name",label:"Load balancer",w:24,get:r=>r.name},
  {key:"id",label:"OCID",w:16,get:r=>r.id,render:r=><ResourceOcid short showName={false} id={r.id} region={r.region}/>},
  {key:"compartment",label:"Compartment",w:20,get:r=>r.compartment,render:r=><ResourceOcid short id={r.compartment} region={r.region}/>},
  {key:"region",label:"Region",w:14,get:r=>r.region},
  {key:"certificates",label:"Direct certificates",w:18,get:r=>[...new Set(r.attachments.map(a=>a.certificate))].join(", ")},
  {key:"attachments",label:"Attachments",w:8,get:r=>r.attachments.length,sort:r=>r.attachments.length}
];

const generalColumns = [
  {key:"name",label:"Resource",w:32,get:r=>r.name},
  {key:"id",label:"OCID",w:22,get:r=>r.id,render:r=><ResourceOcid short showName={false} id={r.id} region={r.region}/>},
  {key:"compartment",label:"Compartment",w:24,get:r=>r.compartment},
  {key:"region",label:"Region",w:22,get:r=>r.region}
];

export function CloudAdvisor(props) {
  const [id,setId] = useState(catalog[0].id);
  const rule = catalog.find(r=>r.id===id);
  return <section><h2>Cloud Advisor</h2><label>Recommendation <select value={id} onChange={e=>setId(e.target.value)}>
    {[...new Set(catalog.map(r=>r.category))].map(c=><optgroup key={c} label={c}>
      {catalog.filter(r=>r.category===c).map(r=><option key={r.id} value={r.id}>{r.title}</option>)}</optgroup>)}</select></label>
    <AdvisoryResults key={id} {...props} rule={rule}/></section>;
}

function AdvisoryResults({ api, Drawer, Table, search, savedView, rule }) {
  const local = rule.id === "lb-direct-certificate";
  const route = "advisory-findings" + (local ? "" : "?rule="+encodeURIComponent(rule.id));
  const [next,setNext] = useState(null);
  const [loadingMore,setLoadingMore] = useState(false);
  const inFlight = useRef(false);
  const [rows, setRows] = useState([]);
  const [errors, setErrors] = useState([]);
  const [status, setStatus] = useState("Loading advisory findings…");
  const [detail, setDetail] = useState(null);
  const [asOf, setAsOf] = useState("");
  useEffect(() => {
    let active = true;
    api("GET", route).then(data => {
      if (!active) return;
      setRows(data.items || []);
      setNext(data.next || null);
      setErrors(data.errors || []);
      setAsOf(data.started || "");
      setStatus(!data.enabled ? "This advisory rule is disabled in Admin." :
        data.unavailable ? "OCI has not published this recommendation in this tenancy." : data.pending ? "Waiting for the first inventory scan." : "");
    }).catch(e => { if (active) { setErrors([e.message]); setStatus(""); } });
    return () => { active = false; };
  }, [api,route]);
  async function loadNext() {
    if (!next || inFlight.current) return;
    inFlight.current = true;
    setLoadingMore(true);
    try {
      const page = await api("GET",route+"&page="+encodeURIComponent(next));
      if (!page.enabled) {setRows([]);setStatus("This advisory rule is disabled in Admin.");}
      else setRows(old=>[...old,...page.items]);
      setNext(page.next);setErrors([]);
    } catch(e){setErrors([e.message]);}
    finally {inFlight.current = false;setLoadingMore(false);}
  }
  return <section><p>{rule.category} · {rule.source}</p><p>{rule.why}</p>
    {asOf && <p>Inventory scan · {new Date(asOf).toLocaleString()}</p>}
    {status && <p role="status">{status}</p>}
    {errors.length > 0 && <details className="err"><summary>Inventory is incomplete ({errors.length} errors)</summary>
      <ul>{errors.map((e,i) => <li key={i}>{e}</li>)}</ul></details>}
    {!status && <Table savedView={savedView} cols={local ? columns : generalColumns} rows={rows} q={search} exportName="Cloud Advisor" onRow={setDetail}
      exportHistory={{loading:loadingMore, error:errors.length > 0, loadMore:next ? loadNext : null}}
      empty={errors.length ? "No findings in the available inventory." : "No pending findings for this recommendation."}/>}
    {next && <ActionButton className="btn ghost" working="Loading…" pending={loadingMore} onClick={loadNext}>Load more resources</ActionButton>}
    {detail && <Drawer wide dismissOutside onClose={()=>setDetail(null)}>
      <h2>{detail.name}</h2><div className="mute">{local ? "Load balancer" : detail.resource_type || rule.category} {detail.region && " · "+detail.region}</div>
      <div className="resource-ocid-line"><ResourceOcid id={detail.id} name={detail.name} region={detail.region}/></div>
      <div className="sec">Finding</div><p><span className="kind">Advisory</span> {rule.title}</p>
      <dl className="grant-policy">{detail.compartment && <><dt>Compartment</dt><dd><ResourceOcid id={detail.compartment_id || detail.compartment} name={detail.compartment} region={detail.region}/></dd></>}
        {(detail.observed || asOf) && <><dt>Last observed</dt><dd>{new Date(detail.observed || asOf).toLocaleString()}</dd></>}</dl>
      {local && <><div className="sec">Affected attachments ({detail.attachments.length})</div>
      <table className="dt"><thead><tr><th>Type</th><th>Name</th><th>Certificate</th></tr></thead>
        <tbody>{detail.attachments.map(a=><tr key={a.kind+a.name}><td>{a.kind}</td><td>{a.name}</td><td>{a.certificate}</td></tr>)}</tbody></table></>}
      <div className="sec">Why this was flagged</div><p>{detail.evidence || rule.why}</p>
      {Object.keys(detail.facts || {}).length > 0 && <dl className="grant-policy">{Object.entries(detail.facts).map(([label,value])=>
        <React.Fragment key={label}><dt>{label}</dt><dd>{value}</dd></React.Fragment>)}</dl>}
      <div className="sec">Recommended action</div><p>{rule.action}</p>
      {rule.aws && <p>Related AWS Trusted Advisor guidance · {rule.aws}</p>}
      {local ? <a href={guide} target="_blank" rel="noreferrer">Load balancer certificate management ↗</a> :
        <a href={rule.source==="OCI Limits" ? "https://docs.oracle.com/en-us/iaas/Content/General/Concepts/servicelimits.htm" :
          rule.cis ? "https://docs.oracle.com/en-us/iaas/Content/Security/Reference/configuration_security.htm" :
          "https://docs.oracle.com/en-us/iaas/Content/CloudAdvisor/Concepts/view-recommendations.htm"} target="_blank" rel="noreferrer">Oracle guidance ↗</a>}
    </Drawer>}
  </section>;
}
