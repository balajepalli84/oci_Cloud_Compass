import ResizableTable from "./ResizableTable.jsx";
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

function PrivilegeEvidence({subject,region,api}) {
  const recorded = subject?.grants?.length > 0;
  const [lookup,setLookup] = useState(null);
  useEffect(() => {
    let active = true;
    setLookup(null);
    if (!recorded && subject?.id?.startsWith("ocid1.user.")) {
      api("GET","credential-privilege?user="+encodeURIComponent(subject.id))
        .then(data => { if (active) setLookup(data); })
        .catch(error => { if (active) setLookup({error:error.message}); });
    }
    return () => { active=false; };
  },[api,subject?.id,recorded]);
  const evidence = recorded ? subject : lookup?.subject;
  return <section><h3>Why this user is privileged</h3>
    <p>{recorded ? "Grants saved with this alert." : "This alert did not save its original grants. The evidence below comes from the latest Privileged Access inventory."}
      {evidence?.inventory_at && <> Inventory checked {formatTime(evidence.inventory_at)}.</>}</p>
    {!recorded && !lookup && subject?.id?.startsWith("ocid1.user.") && <p>Loading privilege evidence…</p>}
    {lookup?.error && <p role="alert">Privilege evidence could not be loaded. {lookup.error}</p>}
    {lookup && !lookup.error && !evidence?.grants?.length && <p>No privileged grant was found for this user in the latest inventory.</p>}
    <ul className="anomaly-grants">{evidence?.grants?.map((g,i)=><li key={i}>
      <strong>{g.access}</strong>{g.rule_id && <> · {g.rule_id}</>}
      {g.source_label && <div>{g.source_label}</div>}
      {g.policy_id && <div>Granting policy · <Reference id={g.policy_id} name={g.policy_name} region={region}/></div>}
      {g.policy_statements?.map((s,j)=><div key={j}><code>{s}</code></div>)}
      {g.group_ocid && <div>Group · <Reference id={g.group_ocid} region={region}/></div>}
      {g.role_id && <div>Domain role ID · <code>{g.role_id}</code></div>}
    </li>)}</ul>
    {evidence?.grant_count>evidence?.grants?.length && <p>Showing {evidence.grants.length} of {evidence.grant_count} grants.</p>}
  </section>;
}

export function AuditDetails({item,api}) {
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
    {item.rule==="AD-002" && <PrivilegeEvidence subject={subject} region={region} api={api}/>}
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
    {item.rule!=="AD-002" && subject?.grants?.length>0 && <><h3>Privileged access at detection</h3><ul className="anomaly-grants">
      {subject.grants.map((grant,index)=><li key={index}><strong>{grant.access}</strong>
        {grant.policy_id && <div><Reference id={grant.policy_id} name={grant.policy_name} region={region}/></div>}
        {grant.group_ocid && <div><Reference id={grant.group_ocid} region={region}/></div>}</li>)}
    </ul></>}
    <h3>Audit record</h3>
    <dl className="anomaly-details">
      <dt>Operation</dt><dd><strong>{item.event_name}</strong>{item.action && ` · ${item.action}`}{item.status && ` · HTTP ${item.status}`}</dd>
      <dt>Created</dt><dd>{formatTime(item.created_at)}</dd>
      <dt>Event time</dt><dd>{formatTime(item.event_time)}</dd>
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

function useAnomalyHistory(api, route) {
  const [page, setPage] = useState({items:[], loading:true});
  const active = React.useRef(null);
  useEffect(() => {
    const request = {busy:true};
    active.current = request;
    setPage({items:[], loading:true});
    api("GET", route).then(data => {
      if (active.current === request) setPage({...data, loading:false});
    }).catch(error => {
      if (active.current === request) setPage({items:[], loading:false, error:error.message});
    }).finally(() => { request.busy = false; });
    return () => { active.current = null; };
  }, [api, route]);
  async function more() {
    const request = active.current;
    if (!page.next || !request || request.busy) return;
    request.busy = true;
    setPage(p => ({...p, loading:true, error:null}));
    try {
      const data = await api("GET", route + "?next=" + encodeURIComponent(page.next));
      if (active.current === request) setPage(p => ({...data, items:[...p.items, ...data.items], loading:false}));
    } catch (error) {
      if (active.current === request) setPage(p => ({...p, error:error.message, loading:false}));
    } finally { request.busy = false; }
  }
  return [page, more];
}

const createdColumn = {key:"created_at", label:"Created", get:r=>formatTime(r.created_at), sort:r=>r.created_at || ""};

function AuditActivity({api,Table,Drawer,search,searchFilters,savedView}) {
  const [result, more] = useAnomalyHistory(api, "audit-detections");
  const [selected,setSelected]=useState(null);
  const cols=[
    createdColumn,
    {key:"rule",label:"Rule",get:r=>r.rule}, {key:"title",label:"Detection",get:r=>r.title},
    {key:"severity",label:"Severity",get:r=>r.severity,sort:r=>severityRank[r.severity] || 0,render:r=><Severity level={r.severity}/>},
    {key:"actor",label:"Principal",get:r=>r.actor?.principal_name || r.actor?.principal_id || "Unavailable"},
  ];
  return <>{result.error && <p role="alert">{result.error}</p>}
    <Table extraFilters={searchFilters} savedView={savedView} cols={cols} rows={result.items} q={search} onRow={setSelected}
      more={!!result.next} onMore={more} historyError={!!result.error} loading={result.loading}
      defaultSort={{key:"title",dir:1}} empty="No matching detections."/>
    {selected && <Drawer wide dismissOutside onClose={()=>setSelected(null)}>
      <AuditDetails key={selected.event_id} item={selected} api={api}/>
    </Drawer>}</>;
}

export default function AnomalyActivity(input) {
  const [view,setView]=useState("audit");
  useEffect(()=>{if(!input.savedView?.key)return;
    try {const [user]=JSON.parse(input.savedView.key.slice("compass.savedViews.".length));const v=localStorage.getItem("compass.defaultScreen."+user+".anomalyView");
      if(["cost","audit","registry"].includes(v))setView(v);
    } catch {}
  },[input.savedView?.key]);
  const props={...input,savedView:input.savedView && {...input.savedView,key:input.savedView.key+"."+view}};
  return <section><h2>Anomaly Activity</h2><div className="view-toggle" role="group" aria-label="Anomaly type">
    {[["cost","Service cost"],["audit","Audit detections"],["registry","Container Registry"]].map(([id,label])=><button key={id} aria-pressed={view===id}
      onClick={()=>setView(id)}>{label}</button>)}</div>
    {view==="cost"?<CostActivity {...props}/>:view==="registry"?<RegistryActivity {...props}/>:<AuditActivity {...props}/>}</section>;
}

function RegistryActivity({api, Table, Drawer, search,searchFilters,savedView}) {
  const [result, more] = useAnomalyHistory(api, "registry-activity");
  const [selected,setSelected]=useState(null);
  const cols=[
    createdColumn,
    {key:"resource_name",label:"Repository",get:r=>r.resource_name},
    {key:"region",label:"Region",get:r=>r.region},
    {key:"last_push",label:"Last push",get:r=>r.last_push ? formatTime(r.last_push) : "No recorded push"},
    {key:"days",label:"Days inactive",get:r=>r.days},
  ];
  return <>{result.error && <p role="alert">{result.error}</p>}
    <Table extraFilters={searchFilters} savedView={savedView} cols={cols} rows={result.items} q={search} onRow={setSelected}
      more={!!result.next} onMore={more} historyError={!!result.error} loading={result.loading}
      defaultSort={{key:"resource_name",dir:1}} empty="No matching detections."/>
    {selected && <Drawer wide dismissOutside onClose={()=>setSelected(null)}>
      <h2>{selected.resource_name}</h2><Severity level="LOW"/> · AD-033
      <h3>Why Compass flagged this</h3><p>{selected.title}. The threshold is 90 days.</p>
      <dl className="anomaly-details"><dt>Repository</dt><dd><Reference id={selected.resource_ocid} name={selected.resource_name} region={selected.region}/></dd>
      <dt>Compartment</dt><dd><Reference id={selected.compartment_id} region={selected.region}/></dd>
      <dt>Region</dt><dd>{selected.region}</dd><dt>Images</dt><dd>{selected.image_count}</dd>
      <dt>Detection created</dt><dd>{formatTime(selected.created_at)}</dd><dt>Repository created</dt><dd>{formatTime(selected.created)}</dd><dt>Last push</dt><dd>{selected.last_push ? formatTime(selected.last_push) : "No recorded push"}</dd>
      <dt>Observed</dt><dd>{formatTime(selected.event_time)}</dd></dl>
    </Drawer>}</>;
}

function CostActivity({api,Table,Drawer,search,searchFilters,savedView}) {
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
    <Table extraFilters={searchFilters} savedView={savedView} rows={result?.items || []} cols={columns} q={search} onRow={setSelected}
      loading={!result && !error} defaultSort={{key:"increase",dir:-1}}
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
      <ResizableTable layout="spend-change" className="dt"><thead><tr><th>Compartment</th><th>Region</th><th>Previous spend</th><th>Current spend</th><th>Change</th></tr></thead>
        <tbody>{selected.locations.map(row=><tr key={JSON.stringify([row.compartmentId || row.compartment,row.region])}>
          <td>{row.compartmentId ? <ResourceOcid id={row.compartmentId} name={row.compartment} region={row.region} short/> : row.compartment}</td>
          <td>{row.region}</td><td>{money(row.previous)}</td><td>{money(row.current)}</td><td>{money(row.increase)}</td>
        </tr>)}</tbody></ResizableTable>
    </Drawer>}
  </section>;
}
