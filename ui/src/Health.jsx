import { useState } from "react";
import { platformIssues, scanFollowups, validatorIssues } from "./health.js";
import "./health.css";

const time = stamp => stamp ? new Date(stamp).toLocaleString() : "Unknown";

function Evidence({ item }) {
  return <details>
    <summary>View details{item.rows?.length > 1 && " · " + item.rows.length + " checks"}</summary>
    {item.detail && <pre>{item.detail}</pre>}
    {item.entries?.map((row, index) => <div key={index}>
      <b>{row.resource_name || row.resource_id}</b> · {row.region} · {row.compartment}
      {row.resolution === "inaccessible" && <p>{row.reason === "resource_deleted" ? "OCI confirmed deletion" : "Missing from inventory, deletion unconfirmed"} · <code>{row.resource_id}</code></p>}
      <p>Last failure {time(row.last)} · {row.count} occurrences {row.closed && " · Verified " + time(row.closed)}</p>
    </div>)}
    {item.rows?.map((row,index) => <div key={index}>
      <b>{time(row.at)}</b> · {row.layer} · {row.recovered ? "Check passed on retry" : "Failure recorded"}
      {row.events?.length ? row.events.map((event,i) => <p key={i}>
        {time(event.at)} · {event.count} {event.type} {event.code} {event.message}
      </p>) : <pre>{[row.first, row.error !== row.first && row.error].filter(Boolean).join("\n")}</pre>}
      {row.layer?.endsWith(" invocation errors") && <small>These are function responses. The validator checks metrics and does not rerun the function.</small>}
    </div>)}
  </details>;
}

export default function Health({status, details, scan}) {
  const [view, setView] = useState("attention");
  const [limit, setLimit] = useState(6);
  const report = status?.validator;
  const issues = [...scan, ...scanFollowups(details), ...validatorIssues(report), ...platformIssues(status)];
  const tabs = [["attention","Needs attention"],["progress","In progress"],["dead","Dead letter queue"],["history","History"]];
  const shown = issues.filter(item => item.state === view);
  const pending = issues.some(item => item.state === "progress");
  const checks = report?.checks;
  return <div className="ops">
    {report && <div className="ops-stamps">
      <span>Last validation <b>{time(report.lastRun)}</b></span>
      {["Priced import markers","7-day dashboard"].map(key => checks?.[key]?.lastSuccess &&
        <span key={key}>{key === "7-day dashboard" ? "7-day view updated" : "Latest verified import"} <b>{time(checks[key].lastSuccess)}</b></span>)}
    </div>}
    <div className="ops-tabs" role="group" aria-label="Health filters">
      {tabs.map(([id,title]) => <button type="button" key={id} aria-pressed={view === id} onClick={() => { setView(id); setLimit(6); }}>
        {title} <strong>{issues.filter(item => item.state === id).length}</strong>
      </button>)}
    </div>
    {!shown.length && <p role="status">{view === "attention" ? pending ? "Checks are in progress. Results may change." :
      "No open issues reported by the available checks." : view === "dead" ? "No inaccessible findings." : view === "history" ? "No previous incidents recorded." : "No recovery or scan in progress."}</p>}
    {shown.slice(0,limit).map((item,index) => <article className="ops-issue" key={view + item.title + index}>
      <header><strong>{item.title}</strong><span className={"ops-state " + item.state}
        data-verified={item.state === "history" && ["Recovered","Deleted","Check passed on retry"].includes(item.label)}>{item.label}</span>
        {item.at && <small>{time(item.at)}</small>}</header>
      <p>{item.impact} {item.state === "dead" && <b>{item.entries.length} {item.entries.every(row => row.key) ? "finding(s)" : "check(s)"}</b>} {item.verifiedAt && <small>Verified {time(item.verifiedAt)}</small>}</p>
      <div className="ops-action">{item.action}</div>
      {item.content}
      {(item.rows || item.entries || item.detail) && <Evidence item={item}/>}
    </article>)}
    {shown.length > limit && <button className="btn ghost" onClick={() => setLimit(limit + 6)}>Show more ({shown.length - limit} remaining)</button>}
  </div>;
}
