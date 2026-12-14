import React, { useEffect, useState } from "react";
import { billingWindow } from "../../finops/src/billing-time.mjs";

const RETENTION_MS = 14 * 86400000;

function storedDismissals(key) {
  try {
    const saved = JSON.parse(localStorage.getItem(key)) || {};
    if (Array.isArray(saved)) return Object.fromEntries(saved.map(id => [id, Date.now()]));
    return saved;
  } catch {
    return {};
  }
}

export function PortalAlerts({ api, user, onReviewFinOps }) {
  const key = "compass.policyAlerts." + user;
  const [dismissed, setDismissed] = useState(() => storedDismissals(key));
  const [alerts, setAlerts] = useState([]);
  const [spike, setSpike] = useState(null);
  const [remoteCosts,setRemoteCosts] = useState([]);
  const [saving,setSaving] = useState(false);
  const [error,setError] = useState("");
  const hasFinOps = Boolean(onReviewFinOps);

  useEffect(() => {
    let active = true;
    let revision = 0;
    const refresh = async () => {
      const request = ++revision;
      const [policy, spending] = await Promise.allSettled([
        api("GET", "portal-alerts"),
        hasFinOps ? api("GET", "cost-spike") : Promise.resolve({})
      ]);
      if (!active || request !== revision) return;
      if (policy.status === "fulfilled") {
        setAlerts(policy.value.alerts || []);
        setRemoteCosts(policy.value.dismissedCosts || []);
      }
      if (policy.status === "fulfilled" && spending.status === "fulfilled") setSpike(spending.value.spike);
    };
    const syncDismissals = event => {
      if (event.key === key) setDismissed(storedDismissals(key));
    };
    refresh();
    window.addEventListener("storage", syncDismissals);
    const timer = setInterval(refresh, 60000);
    return () => {
      active = false;
      clearInterval(timer);
      window.removeEventListener("storage", syncDismissals);
    };
  }, [api, key, hasFinOps]);

  const pending = new Map(alerts.filter(alert => !dismissed[alert.event_id] && !(alert.aliases || []).some(id=>dismissed[id]))
    .map(alert => [alert.event_id, alert]));
  const spikeId = spike && "cost-spike:" + spike.day;
  const showSpike = hasFinOps && spikeId && !dismissed[spikeId] && !remoteCosts.includes(spikeId);
  if (showSpike) pending.set(spikeId, null);
  if (!pending.size) return null;

  async function dismiss(review = false) {
    if (saving) return;
    setSaving(true);setError("");
    const ids = [...pending.keys()];
    try {
      for (let i=0;i<ids.length;i+=200) await api("POST","portal-alerts",{ids:ids.slice(i,i+200)});
    } catch (e) {
      setError(e.message || "Could not save dismissal. Please retry.");
      return;
    } finally {setSaving(false);}
    const now = Date.now();
    const stored = { ...storedDismissals(key), ...dismissed };
    const next = Object.fromEntries(Object.entries(stored).filter(([, at]) => now - at < RETENTION_MS));
    for (const id of pending.keys()) next[id] = now;
    setDismissed(next);
    try { localStorage.setItem(key, JSON.stringify(next)); } catch {}
    if (review) location.hash = "cost="+spike.day;
  }

  return <div className="overlay"><section className="card cost-spike" role="alertdialog" aria-modal="true" aria-labelledby="portal-alerts-title">
    <h2 id="portal-alerts-title">{pending.size === 1 ? "Compass alert" : `${pending.size} Compass alerts`}</h2>
    <ul className="portal-alert-list">
      {showSpike && <li><strong>Daily spending increased</strong>
        <p>USD spending rose by <strong>${Number(spike.increase).toFixed(2)}</strong> between these OCI billing days, shown in your time zone.</p>
        <p>{billingWindow(spike.previous_day)} · ${Number(spike.previous).toFixed(2)}<br/>{billingWindow(spike.day)} · ${Number(spike.current).toFixed(2)}</p>
        <a href={"#cost="+encodeURIComponent(spike.day)} target="_blank" rel="noopener">View spending for this day</a>
      </li>}
      {[...pending.values()].filter(Boolean).map(alert => {
        const ref = alert.event_time.slice(0,10)+"/"+alert.event_id;
        const warning = alert.source === "privileged-access" && alert.title === "Privileged access warning";
        const target = alert.resource?.name || alert.resource?.id;
        const links = alert.links?.length ? alert.links : warning ? [] : [["alert", ref]];
        return <li key={alert.event_id}><strong>{alert.title}</strong><p>{alert.message}</p>
          {warning && <p><a href={"#alert="+encodeURIComponent(ref)} target="_blank" rel="noopener">
            {target || "View recorded warning"}</a></p>}
          <small>{new Date(alert.event_time).toLocaleString()}</small><div>{links.map(([kind,id],i)=>
            <a key={id} href={"#"+kind+"="+encodeURIComponent(id)} target="_blank" rel="noopener">{kind==="profile"?"View privileged access":kind==="detection"?"View detection":kind==="finding"?"View finding":kind==="access-event"?"View access event":"View alert"}{links.length>1?" "+(i+1):""} </a>)}</div></li>;
      })}
    </ul>
    {error && <p role="alert">{error}</p>}
    <button className="btn" disabled={saving} autoFocus onClick={() => dismiss()}>{pending.size === 1 ? "Dismiss" : "Dismiss all"}</button>
    {showSpike && <button className="btn ghost" disabled={saving} onClick={() => dismiss(true)}>Review in FinOps</button>}
  </section></div>;
}
