import React, { useState } from "react";
import ChangeValue from "./ChangeValue.jsx";
import ResourceOcid, { OcidText } from "./ResourceOcid.jsx";
import { exactPath } from "./activity.js";
import { actorName, compartmentPath, eventChangeSummary, resourceLabel, ROOT_PATH, timelineCategory, timelineTone } from "./timeline.js";

const shortTime = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
const fullTime = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "long" });
const timeLabel = (value, formatter) => value && !Number.isNaN(Date.parse(value)) ? formatter.format(new Date(value)) : "Time unavailable";
const sourceLabels = {
  "audit-log": "OCI Audit",
  "events-service": "OCI Events",
  "events-service + audit-log lookup": "OCI Events and Audit",
  "configuration-scan": "Configuration scan",
  "configuration-audit": "Configuration history · OCI Audit attribution",
};

function EvidenceValue({ row, side, tone }) {
  const summary = row.rule_summary?.[side];
  return <div className={`activity-value activity-value-${tone}`}>
    <b>{side === "before" ? "Previous" : "New"}</b>
    {summary ? <>
      {summary.items.map((item, index) => <div key={index}>{item}</div>)}
      {summary.remaining > 0 && <small>{summary.remaining} more recorded entries</small>}
    </> : <ChangeValue value={row[side]} side={side} operation={row.op} />}
  </div>;
}

function ChangeDetails({ event, ignored, extraEvidence, linkedEvidence }) {
  const rows = [...(event.audit_diff || []), ...(event.identity?.fields || []).map((row) => ({ ...row, op: "changed" }))];
  const groups = new Map();
  const json = rows.map(({ path, op, before, after, values_hidden }) => values_hidden ? { path, op, values_hidden } :
    { path, op, before, after });
  for (const row of rows) {
    const key = exactPath(row.path);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(row);
  }
  const ordered = [...groups].sort(([, a], [, b]) => Number(b.some((row) => row.rule_summary)) - Number(a.some((row) => row.rule_summary)));
  return <section className="card activity-detail-card">
    <div className="activity-detail-title"><h3>What changed</h3>
      {groups.size > 0 && <span className="mute">{groups.size} changed {groups.size === 1 ? "field" : "fields"}</span>}
    </div>
    <div className="timeline-differences">
      {ordered.map(([field, values], index) => {
        const counts = { added: 0, removed: 0, changed: 0 };
        for (const value of values) counts[changeType(value)]++;
        return <details key={field} open={index === 0 && !values.every((row) => row.values_hidden)}>
          <summary><span>{field}{ignored.has(field) && <span className="ignored-field-label">Suppressed</span>}</span>
            <span className="timeline-counts">{Object.entries(counts).filter(([, count]) => count).map(([type, count]) =>
              <span className={`activity-change-type activity-change-type-${type}`} key={type}>{count} {type}</span>
            )}</span>
          </summary>
          <div className="timeline-evidence">{values.map((row, i) => row.values_hidden ?
            <p className="mute" key={i}>Values hidden</p> :
            <div className="timeline-comparison" key={i}>
              <EvidenceValue row={row} side="before" tone={row.op === "added" ? "missing" : "removed"} />
              <EvidenceValue row={row} side="after" tone={row.op === "removed" ? "missing" : "added"} />
            </div>)}</div>
        </details>;
      })}
      {extraEvidence && <details><summary>Identity and membership changes</summary><div className="timeline-evidence">{extraEvidence}</div></details>}
      {linkedEvidence && <details><summary>Linked scan changes</summary><div className="timeline-evidence">{linkedEvidence}</div></details>}
      {rows.length > 0 && <details><summary>Recorded JSON</summary><pre className="activity-json"><OcidText value={JSON.stringify(json, null, 2)} /></pre></details>}
    </div>
    {!rows.length && !extraEvidence && !linkedEvidence && <p className="mute">No field changes were recorded for this event.</p>}
  </section>;
}

function changeType(row) {
  return ["added", "removed"].includes(row.op) ? row.op : "changed";
}

function Comparison({ previous, current }) {
  return <section className="card timeline-compare"><h3>Recorded changes</h3>
    <div className="timeline-comparison">
      {[[previous, "Previous event"], [current, "Selected event"]].map(([event, label]) => <div key={label}>
        <b>{label}</b><p className="mute">{timeLabel(event.event_time, shortTime)}</p>
        <p>{eventChangeSummary(event) || "No field-level detail recorded"}</p>
        <ul>{[...new Set((event.configuration_change?.diff || event.audit_diff || []).map(({ path }) => exactPath(path)))].slice(0, 8).map((field) => <li key={field}>{field}</li>)}</ul>
      </div>)}
    </div>
  </section>;
}

const actionIcons = {
  resource: <><path d="m12 3 8 4.5v9L12 21l-8-4.5v-9z" /><path d="m4 7.5 8 4.5 8-4.5M12 12v9" /></>,
  compartment: <path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" />,
};

function ActionIcon({ name }) {
  return <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor"
    strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{actionIcons[name]}</svg>;
}

export default function ActivityTimeline({ event, events, onSelect, onCompartment, onResource, suppression, ignored, extraEvidence, linkedEvidence, configurationEvidence }) {
  const [compare, setCompare] = useState(false);
  const resource = event.resource || {};
  const region = resource.region || event.region;
  const index = events.findIndex((item) => item.event_id === event.event_id);
  const previous = index >= 0 ? events[index + 1] : null;
  const next = index > 0 ? events[index - 1] : null;
  const comparable = Boolean(resource.id && previous?.resource?.id === resource.id);
  const config = event.configuration_change;
  const context = [config ? ["Change ID", config.change_id] : ["Event ID", event.event_id], ["IP address", event.actor?.ip_address], ["Region", region],
    ["Identity domain", event.identity?.domain], ["Request ID", event.request_id]].filter(([, value]) => value);
  const path = compartmentPath(event);
  const summary = eventChangeSummary(event);
  return <section className="story-detail" data-tone={timelineTone(event)} aria-label={config ? "Selected configuration change details" : "Selected event details"}>
    <div className="story-detail-header">
      <div>
        <div className="story-detail-tags">
          <span className="timeline-category"><i aria-hidden="true" />{timelineCategory(event)}</span>
          {summary && <span className="story-delta">{summary}</span>}
        </div>
        <h3>{event.label || "Activity event"}</h3>
        <div className="story-resource-actions">
          {resource.id && <>
            {onResource ? <button type="button" className="story-action story-action-resource" onClick={() => onResource(resource.id)}>
              <ActionIcon name="resource" />{resourceLabel(event)}
            </button> : <span className="story-action-label"><ActionIcon name="resource" />{resourceLabel(event)}</span>}
            <ResourceOcid id={resource.id} name={resource.name} region={region} />
          </>}
          {onCompartment && <button type="button" className="story-action" onClick={() => onCompartment(path)} title="Filter to this compartment">
            <ActionIcon name="compartment" />{path === ROOT_PATH ? "Root" : path}
          </button>}
        </div>
      </div>
      {suppression}
    </div>
    <dl className="story-meta">
      <div><dt>Actor</dt><dd><OcidText value={actorName(event) || "Caller unavailable"} /></dd></div>
      <div><dt>{config ? (config.time_source === "audit" ? "Change time" : "Scan observation time") : "Event time"}</dt><dd><time dateTime={event.event_time}>{timeLabel(event.event_time, fullTime)}</time></dd></div>
      {event.source && <div><dt>Source</dt><dd>{sourceLabels[event.source] || event.source}</dd></div>}
    </dl>
    {config ? <section className="card activity-detail-card">
      <div className="activity-detail-title"><h3>Configuration changes</h3></div>
      {configurationEvidence}
    </section> : <ChangeDetails event={event} ignored={ignored} extraEvidence={extraEvidence} linkedEvidence={linkedEvidence} />}
    {comparable && <label className="timeline-toggle"><input type="checkbox" checked={compare} onChange={(e) => setCompare(e.target.checked)} /> Compare with previous event</label>}
    {compare && comparable && <Comparison previous={previous} current={event} />}
    {context.length > 0 && <details className="card timeline-event-context">
      <summary>{config ? "Change context" : "Event context"}</summary>
      <dl>{context.map(([label, value]) => <div key={label}><dt>{label}</dt><dd><OcidText value={value} /></dd></div>)}</dl>
    </details>}
    <div className="story-detail-nav">
      <button type="button" className="btn ghost" disabled={!previous} onClick={() => onSelect(previous)}>← Older event</button>
      <button type="button" className="btn ghost" disabled={!next} onClick={() => onSelect(next)}>Newer event →</button>
    </div>
  </section>;
}
