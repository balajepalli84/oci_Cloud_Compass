import { useEffect, useState } from "react";
import ActionButton, { Pending } from "./ActionButton.jsx";
import { OcidText } from "./ResourceOcid.jsx";

const when = (stamp) => stamp ? new Date(stamp).toLocaleString() : "—";

export function AuditCoverage({ api }) {
  const [regions, setRegions] = useState(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    api("GET", "audit-coverage")
      .then((result) => { if (active) setRegions(result.regions); })
      .catch((e) => { if (active) setError(e.message); });
    return () => { active = false; };
  }, [api]);
  return <section className="coverage-panel" aria-label="Audit coverage">
    <div className="coverage-header"><h2>Audit coverage</h2><p>Regions monitored for Audit alerts</p></div>
    <div className="coverage-body">
      {error ? <p className="err" role="alert">{error}</p> : !regions ? <Pending>Loading regions…</Pending> :
        regions.length ? <ul className="coverage-regions">{regions.map((region) => <li key={region}>{region}</li>)}</ul> :
          <p className="mute">No regions are configured.</p>}
      <p className="mute">To add monitored regions, update the region list and deploy the Terraform scripts.</p>
    </div>
  </section>;
}

export function NotificationSample({ notification }) {
  if (!notification) return null;
  return <details className="notification-sample">
    <summary>Sample notification</summary>
    <strong>{notification.subject}</strong>
    <pre>{notification.body}</pre>
  </details>;
}

export function RuleTest({ api, buildRule, testKey }) {
  const [region, setRegion] = useState("");
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const show = result?.key === testKey && result.region === region ? result.data : null;
  const test = async () => {
    setError("");
    setResult(null);
    try {
      const rule = buildRule();
      if (rule) setResult({ key: testKey, region, data: await api("POST", "rule-preview", { rule, region }) });
    } catch (e) { setError(e.message); }
  };
  return <div className="feature-panel rule-test">
    <h3>Test before enabling</h3>
    <p className="mute">Check one region against saved data. The test sends no notifications.</p>
    <div className="feature-action">
      <label>Region <input value={region} placeholder="Rule’s default region" onChange={(e) => setRegion(e.target.value.trim())} maxLength={40} /></label>
      <ActionButton className="btn ghost" working="Testing rule…" onClick={test}>Test rule</ActionButton>
    </div>
    {error && <p className="err" role="alert">{error}</p>}
    {show && <div className="feature-result" aria-live="polite">
      {show.message ? <p>{show.message}</p> : <>
        <div className="feature-counts">
          <span><b>{show.matches}</b> matches</span>
          {show.checked !== null && <span><b>{show.checked}</b> resources checked</span>}
          <span><b>{show.eligible}</b> eligible for notification</span>
        </div>
        <p className="hint">{show.source} · {show.region}{show.timestamp ? ` · ${when(show.timestamp)}` : ""}</p>
        {show.limited && <p className="hint">This test sampled part of the stored data.</p>}
        {show.notify_mode !== "none" && <p className="hint">{show.notify_mode === "on_every_scan" ? "Alerts on each scan with eligible findings." : "Alerts when eligible findings are newly detected."}</p>}
        {!!show.samples?.length && <ul className="sample-list">{show.samples.map((f, i) => <li key={i}>
          <b><OcidText value={f.resource_name || f.resource_id} /></b>{f.compartment_path && <span> · {f.compartment_path}</span>}
        </li>)}</ul>}
        <NotificationSample notification={show.notification} />
      </>}
    </div>}
  </div>;
}

function Ticket({ ticket }) {
  let safeUrl = null;
  try {
    const url = new URL(ticket);
    if (url.protocol === "https:" && !url.username && !url.password) safeUrl = url.href;
  } catch { /* a ticket can be a plain reference */ }
  return safeUrl ? <a href={safeUrl} target="_blank" rel="noreferrer">{ticket}</a> : ticket;
}

export function ResourceTracker({ resourceId, resourceName, tracker, api, onChanged }) {
  const [form, setForm] = useState(null);
  const [error, setError] = useState("");
  const { owner = "", ticket = "", notes = "", updated_at = "" } = tracker || {};
  const assigned = owner || ticket || notes;
  const save = async () => {
    setError("");
    try {
      const result = await api("POST", "resource-trackers", { resource_id: resourceId, resource_name: resourceName, ...form });
      onChanged(resourceId, result.tracker);
      setForm(null);
    } catch (e) { setError(e.message); }
  };
  return <details className="tracker-panel">
    <summary className="tracker-toggle">
      <span className="tracker-heading">
        <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.7"
          strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><circle cx="12" cy="8" r="3" /><path d="M5 20v-2a4 4 0 0 1 4-4h6a4 4 0 0 1 4 4v2" /></svg>
        <strong>Tracker</strong>
      </span>
      <span className="tracker-owner" title={owner || "Unassigned"}>{owner || "Unassigned"}</span>
      <span className="tracker-chevron" aria-hidden="true" />
    </summary>
    <div className="tracker-content">
      {form ? <div className="owner-form">
        <label>Tracker <input value={form.owner} maxLength={160} placeholder="Person, email, or team" onChange={(e) => setForm({ ...form, owner: e.target.value })} /></label>
        <label>Ticket <input value={form.ticket} maxLength={500} placeholder="Ticket ID or HTTPS link" onChange={(e) => setForm({ ...form, ticket: e.target.value })} /></label>
        <label>Notes<textarea rows={3} value={form.notes} maxLength={1000} placeholder="Add context or next steps…" onChange={(e) => setForm({ ...form, notes: e.target.value })} /></label>
        <div className="feature-action">
          <ActionButton className="btn" working="Saving tracker…" onClick={save}>Save tracker</ActionButton>
          <button className="btn ghost" type="button" onClick={() => { setError(""); setForm(null); }}>Cancel</button>
        </div>
        {error && <p className="err" role="alert">{error}</p>}
      </div> : <div className="feature-action">
        <div className="owner-summary">{ticket && <div><b>Ticket</b> <Ticket ticket={ticket} /></div>}
          {notes && <div className="tracker-notes"><b>Notes</b><div>{notes}</div></div>}
          {!ticket && !notes && <span className="mute">No ticket or notes on this resource.</span>}
        </div>
        <button className="btn ghost" type="button" onClick={() => { setError(""); setForm({ owner, ticket, notes, expected_updated_at: updated_at }); }}>{assigned ? "Edit tracker" : "Set tracker"}</button>
      </div>}
    </div>
  </details>;
}
