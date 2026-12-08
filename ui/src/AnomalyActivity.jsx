import React, {useEffect, useState} from "react";
import ResourceOcid,{OcidText} from "./ResourceOcid.jsx";

const usd=new Intl.NumberFormat(undefined,{style:"currency",currency:"USD"});
const money=value=>usd.format(Number(value));
const severityRank={CRITICAL:5,HIGH:4,MEDIUM:3,LOW:2,INFO:1};
const formatTime=value=>value ? new Date(value).toLocaleString() : "Unavailable";

function Severity({level}) {
  return <span className={"badge "+level}>{level}</span>;
}

function Reference({id,name,region}) {
  return id?.startsWith("ocid1.") ? <ResourceOcid id={id} name={name} region={region}/> :
    name || (id ? <code>{id}</code> : <span className="mute">Unavailable</span>);
}

function AuditDetails({item}) {
  const {actor={},subject,region}=item;
  const resource=item.resource_ocid || item.tenancy_id;
  const compartment=item.compartment_id;
  return <>
    <h2>{item.title}</h2>
    <div className="anomaly-meta"><Severity level={item.severity}/><strong>{item.rule}</strong>{item.technique && <span>MITRE ATT&amp;CK {item.technique}</span>}</div>
    <section className={"anomaly-reason "+item.severity}>
      <h3>Why Compass flagged this</h3>
      <p>{item.reason || item.title}</p>
      {item.evidence?.length>0 && <ul>{item.evidence.map(evidence=><li key={evidence}><OcidText value={evidence}/></li>)}</ul>}
    </section>
    {item.review?.length>0 && <><h3>What to check</h3><ol>{item.review.map(step=><li key={step}>{step}</li>)}</ol></>}
    <h3>Who and what</h3>
    <dl className="anomaly-details">
      <dt>Performed by</dt><dd><Reference id={actor?.principal_id} name={actor?.principal_name || actor?.caller_name} region={region}/></dd>
      {subject && <><dt>Affected {subject.kind.toLowerCase()}</dt><dd><Reference id={subject.id} name={subject.name} region={region}/></dd></>}
      {item.member_id && <><dt>User added to group</dt><dd><Reference id={item.member_id} region={region}/></dd></>}
      {resource && resource!==subject?.id && <><dt>Affected resource</dt><dd><Reference id={resource} name={item.resource_name} region={region}/></dd></>}
      {!resource && item.resource_name && <><dt>Resource name</dt><dd>{item.resource_name}</dd></>}
      <dt>Compartment</dt><dd><Reference id={compartment} name={compartment && compartment===item.tenancy_id ? "Root compartment" : undefined} region={region}/></dd>
      {item.tenancy_id && <><dt>Tenancy</dt><dd><Reference id={item.tenancy_id} region={region}/></dd></>}
      {subject?.domain && <><dt>Identity domain</dt><dd><Reference id={subject.domain_id} name={subject.domain} region={region}/></dd></>}
      {item.credential_fingerprint && <><dt>API key fingerprint</dt><dd><code>{item.credential_fingerprint}</code></dd></>}
    </dl>
    {subject?.grants?.length>0 && <><h3>Privileged access at detection</h3><ul className="anomaly-grants">
      {subject.grants.map((grant,index)=><li key={index}><strong>{grant.access}</strong>
        {grant.policy_id && <div><Reference id={grant.policy_id} name={grant.policy_name} region={region}/></div>}
        {grant.group_ocid && <div><Reference id={grant.group_ocid} region={region}/></div>}</li>)}
    </ul></>}
    <h3>Audit record</h3>
    <dl className="anomaly-details">
      <dt>Operation</dt><dd><strong>{item.event_name}</strong>{item.action && ` · ${item.action}`}{item.status && ` · HTTP ${item.status}`}</dd>
      <dt>Time</dt><dd>{formatTime(item.event_time)}</dd>
      <dt>Region</dt><dd>{region || "Unavailable"}</dd>
      <dt>Audit event ID</dt><dd><code>{item.event_id}</code></dd>
      {item.request_id && <><dt>OCI request ID</dt><dd><code>{item.request_id}</code></dd></>}
      {item.event_type && <><dt>Audit event type</dt><dd><code>{item.event_type}</code></dd></>}
      {actor?.ip_address && <><dt>Source IP</dt><dd><code>{actor.ip_address}</code></dd></>}
      {actor?.auth_type && <><dt>Authentication</dt><dd>{actor.auth_type}</dd></>}
      {!resource && item.resource_id && <><dt>Audit resource reference</dt><dd><OcidText value={item.resource_id}/></dd></>}
    </dl>
  </>;
}
const columns=[
  {key:"day",label:"Billing date (UTC)",get:row=>row.day,w:19},
  {key:"tenancy",label:"Tenancy",get:row=>row.tenancy,w:20},
  {key:"service",label:"Service",get:row=>row.service,w:17},
  {key:"priority",label:"Priority",w:8,get:row=>row.priority || "",render:row=>row.priority &&
    <span className={"badge "+row.priority}>{row.priority[0]+row.priority.slice(1).toLowerCase()}</span>},
  {key:"previous",label:"Previous spend",get:row=>money(row.previous),sort:row=>Number(row.previous),w:12},
  {key:"current",label:"Current spend",get:row=>money(row.current),sort:row=>Number(row.current),w:12},
  {key:"increase",label:"Increase",get:row=>money(row.increase),sort:row=>Number(row.increase),w:12},
];

function AuditActivity({api,Table,Drawer,search}) {
  const [day,setDay]=useState(()=>new Date().toISOString().slice(0,10));
  const [result,setResult]=useState(null);
  const [selected,setSelected]=useState(null);
  useEffect(()=>{
    let active=true;
    setResult(null);
    if(day) api("GET","audit-detections?day="+encodeURIComponent(day))
      .then(data=>{if(active)setResult(data);})
      .catch(err=>{if(active)setResult({error:err.message});});
    return ()=>{active=false;};
  },[api,day]);
  const cols=[
    {key:"event_time",label:"Detected",get:r=>formatTime(r.event_time),sort:r=>r.event_time},
    {key:"rule",label:"Rule",get:r=>r.rule}, {key:"title",label:"Detection",get:r=>r.title},
    {key:"severity",label:"Severity",get:r=>r.severity,sort:r=>severityRank[r.severity] || 0,render:r=><Severity level={r.severity}/>},
    {key:"actor",label:"Principal",get:r=>r.actor?.principal_name || r.actor?.principal_id || "Unavailable"},
  ];
  return <><label>Audit date (UTC) <input type="date" value={day} onChange={e=>setDay(e.target.value)}/></label>
    {result?.error ? <p role="alert">{result.error}</p> : <Table rows={result?.items || []} cols={cols} q={search}
      onRow={setSelected} defaultSort={{key:"event_time",dir:-1}} loading={Boolean(day) && !result} empty="No matching Audit detections."/>}
    {selected && <Drawer wide dismissOutside onClose={()=>setSelected(null)}>
      <AuditDetails item={selected}/>
    </Drawer>}</>;
}

export default function AnomalyActivity(props) {
  const [view,setView]=useState("cost");
  return <section><h2>Anomaly Activity</h2><div className="view-toggle" role="group" aria-label="Anomaly type">
    {[["cost","Service cost"],["audit","Audit detections"],["registry","Container Registry"]].map(([id,label])=><button key={id} aria-pressed={view===id}
      onClick={()=>setView(id)}>{label}</button>)}</div>
    {view==="cost"?<CostActivity {...props}/>:view==="registry"?<RegistryActivity {...props}/>:<AuditActivity {...props}/>}</section>;
}

function RegistryActivity({api, Table, Drawer, search}) {
  const [day,setDay]=useState(()=>new Date().toISOString().slice(0,10));
  const [result,setResult]=useState(null);
  const [selected,setSelected]=useState(null);
  useEffect(()=>{
    let active=true;
    setResult(null);
    if(day) api("GET","registry-activity?day="+encodeURIComponent(day))
      .then(data=>{if(active)setResult(data);})
      .catch(error=>{if(active)setResult({error:error.message});});
    return ()=>{active=false;};
  },[api,day]);
  const cols=[
    {key:"resource_name",label:"Repository",get:r=>r.resource_name},
    {key:"region",label:"Region",get:r=>r.region},
    {key:"last_push",label:"Last push",get:r=>r.last_push ? formatTime(r.last_push) : "No recorded push"},
    {key:"days",label:"Days inactive",get:r=>r.days},
  ];
  return <><label>Scan date (UTC) <input type="date" value={day} onChange={e=>setDay(e.target.value)}/></label>
    {result?.error ? <p role="alert">{result.error}</p> : <Table cols={cols} rows={result?.items || []} q={search}
      onRow={setSelected} loading={Boolean(day) && !result} defaultSort={{key:"days",dir:-1}}
      empty="No stale repositories recorded for this date."/>}
    {selected && <Drawer wide dismissOutside onClose={()=>setSelected(null)}>
      <h2>{selected.resource_name}</h2><Severity level="LOW"/> · AD-033
      <h3>Why Compass flagged this</h3><p>{selected.title}. The threshold is 90 days.</p>
      <dl className="anomaly-details"><dt>Repository</dt><dd><Reference id={selected.resource_ocid} name={selected.resource_name} region={selected.region}/></dd>
      <dt>Compartment</dt><dd><Reference id={selected.compartment_id} region={selected.region}/></dd>
      <dt>Region</dt><dd>{selected.region}</dd><dt>Images</dt><dd>{selected.image_count}</dd>
      <dt>Created</dt><dd>{formatTime(selected.created)}</dd><dt>Last push</dt><dd>{selected.last_push ? formatTime(selected.last_push) : "No recorded push"}</dd>
      <dt>Observed</dt><dd>{formatTime(selected.event_time)}</dd></dl>
    </Drawer>}</>;
}

function CostActivity({api,Table,Drawer,search}) {
  const [result,setResult]=useState(null);
  const [error,setError]=useState("");
  const [selected,setSelected]=useState(null);
  useEffect(()=>{
    let active=true;
    api("GET","service-cost-anomalies").then(data=>{if(active)setResult(data);})
      .catch(err=>{if(active)setError(err.message);});
    return ()=>{active=false;};
  },[api]);
  return <section>
    <p className="mute">Services whose daily spend increased by more than $50 USD in a tenancy. The latest seven comparisons use OCI billing dates.</p>
    {error && <p role="alert">Cost anomalies could not be loaded. {error}</p>}
    <Table rows={result?.items || []} cols={columns} q={search} onRow={setSelected}
      loading={!result && !error} defaultSort={{key:"day",dir:-1}}
      empty={result?.latestComparedDay ? "No anomalies match." : "No completed comparisons are available."}/>
    {selected && <Drawer wide dismissOutside onClose={()=>setSelected(null)}>
      <h2>{selected.service}</h2>
      {selected.priority && <Severity level={selected.priority}/>}
      <p>{selected.tenancy} · {selected.previousDay} to {selected.day} UTC</p>
      <section className={"anomaly-reason "+(selected.priority || "")}>
        <h3>Why Compass flagged this</h3>
        <p>Daily service spend increased by more than $50 USD in this tenancy.</p>
        <p>{money(selected.previous)} → {money(selected.current)} · <strong>{money(selected.increase)} increase</strong></p>
      </section>
      <h3>Spend changes by compartment and region</h3>
      <table className="dt"><thead><tr><th>Compartment</th><th>Region</th><th>Previous spend</th><th>Current spend</th><th>Change</th></tr></thead>
        <tbody>{selected.locations.map(row=><tr key={JSON.stringify([row.compartmentId || row.compartment,row.region])}>
          <td>{row.compartmentId ? <ResourceOcid id={row.compartmentId} name={row.compartment} region={row.region} short/> : row.compartment}</td>
          <td>{row.region}</td><td>{money(row.previous)}</td><td>{money(row.current)}</td><td>{money(row.increase)}</td>
        </tr>)}</tbody></table>
    </Drawer>}
  </section>;
}
