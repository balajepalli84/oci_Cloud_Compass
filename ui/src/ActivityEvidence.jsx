import React from "react";
import { OcidText } from "./ResourceOcid.jsx";

function Fields({ rows }) {
  const present = rows.filter(([, v]) => ["string", "number"].includes(typeof v) && v !== "");
  if (!present.length) return null;
  return <dl className="story-meta">{present.map(([label, value]) =>
    <div key={label}><dt>{label}</dt><dd style={{ overflowWrap: "anywhere" }}><OcidText value={String(value)} /></dd></div>)}</dl>;
}

export default function ActivityEvidence({ event = {}, change }) {
  const actor = event.actor || change?.actor || {};
  const target = event.resource || change?.resource || {};
  const ctx = event.audit_context || {};
  const status = ctx.status ?? event.details?.response_status;
  const code = Number(status);
  const outcome = code >= 200 && code < 300 ? "Succeeded" : code >= 400 && code < 600 ? "Failed" : "";
  return <section className="card activity-detail-card">
    <h3>{change ? "Configuration evidence" : "Audit evidence"}</h3>
    <Fields rows={[
      ["Operation", event.event_name || event.operation || change?.operation],
      ["HTTP result", status ? [status, outcome].filter(Boolean).join(" · ") : null],
      ["Resource", target.name], ["Resource type", target.resource_type],
      ["Compartment", event.compartment_path || target.compartment_path || ctx.compartment_name],
      ["Compartment OCID", target.compartment_id], ["Region", target.region || event.region],
      ["Principal", actor.principal_name], ["Principal OCID", actor.principal_id],
      ["Caller", actor.caller_name], ["Caller ID", ctx.caller_id], ["Source IP", actor.ip_address],
      ["Authentication", actor.auth_type], ["Identity domain", event.identity?.domain],
      ["Attribution", event.actor_note || actor.context], ["Scan run", change?.run_id],
    ["Change ID", change?.change_id], ["Audit event ID", event.configuration_change ? null : event.event_id], ["Request ID", event.request_id],
    ]} />
    {Object.keys(event.resource_settings || {}).length > 0 && <><h4>Recorded resource settings</h4>
      <Fields rows={Object.entries(event.resource_settings).map(([key, value]) => [
        ({ocpus: "OCPUs", gpus: "GPUs", memoryInGBs: "Memory (GB)", sizeInGBs: "Size (GB)"})[key] ||
          key.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/^./, c => c.toUpperCase()), value])} /></>}
    {(ctx.method || ctx.event_type || ctx.grouping_id || ctx.response_time || actor.user_agent) &&
      <details><summary>Request and client details</summary><Fields rows={[
        ["HTTP method", ctx.method], ["Event type", ctx.event_type], ["Grouping ID", ctx.grouping_id],
        ["Response time", ctx.response_time], ["User agent", actor.user_agent],
      ]} /></details>}
    {change?.audit_events?.length > 0 && <details><summary>Matched Audit records ({change.audit_events.length})</summary>
      {change.audit_events.map((a, i) => <Fields key={i} rows={[
        ["Operation", a.event_name], ["Event time", a.event_time], ["Audit event ID", a.event_id],
        ["Request ID", a.request_id], ["Principal", a.actor?.principal_name || a.actor?.principal_id],
      ]} />)}</details>}
  </section>;
}
