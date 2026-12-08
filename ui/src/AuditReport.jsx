import { useRef, useState } from "react";
import ActionButton, { Pending } from "./ActionButton.jsx";
import { sentence } from "./ruleText.js";
import { categoryKey, hasCategory, labelsFor } from "./categories.js";
import reportStyle from "./audit-report.css?raw";

const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const utc = (value) => value ? new Date(value).toISOString().slice(0, 16).replace("T", " ") + " UTC" : "Unavailable";
const labels = (values, fallback) => values?.length ? values.join(", ") : fallback;
const text = (value) => value == null || value === "" ? "—" : esc(value);
const table = (headings, rows) => rows.length ? `<table><thead><tr>${headings.map((h) => `<th scope="col">${esc(h)}</th>`).join("")}</tr></thead><tbody>${rows.map((r) =>
  `<tr>${r.map((v) => `<td>${v}</td>`).join("")}</tr>`).join("")}</tbody></table>` : "<p>No records in this section.</p>";
const incidentKey = (row) => JSON.stringify([row.key, row.first_seen]);
const causeKey = (row) => JSON.stringify([row.resource_id, row.resource_type, row.first_seen]);
function duration(milliseconds) {
  const minutes = Math.max(0, Math.round(milliseconds / 60000));
  const days = Math.floor(minutes / 1440), hours = Math.floor(minutes / 60) % 24;
  return days ? `${days}d ${hours}h` : hours ? `${hours}h ${minutes % 60}m` : `${minutes}m`;
}

function describes(rule) {
  if (rule.audit_events?.length) return `Watches Audit operation ${rule.audit_event_name || rule.audit_events.join(", ")}`;
  if (rule.plugin) return `Runs function ${rule.plugin}`;
  if (rule.violation_when) return `Flags when ${sentence(rule.violation_when)}`;
  if (rule.compliant_when) return `Requires ${sentence(rule.compliant_when)}`;
  if (rule.operations || rule.paths) return `Watches ${labels(rule.operations, "all supported changes")} on ${labels(rule.paths, "any tracked field")}`;
  return "Flags the resource when present";
}

function controlCard(rule, observed, lastSaved, isAlert, trackingEnabled, plannedTypes, controls) {
  const enabled = rule.enabled !== false && (!isAlert || trackingEnabled);
  const last = lastSaved.get(rule.id);
  const eligible = observed.has(rule.id) && last?.enabled !== false;
  const changed = last && ["violation_when", "compliant_when", "scope", "settings", "plugin", "resource_type", "resource_types"].some(
    (key) => JSON.stringify(last[key]) !== JSON.stringify(rule[key]));
  const execution = isAlert ? "Event alert or recorded change" : eligible ? changed ? "Included · using earlier definition" : "Included" : "No evidence in last plan";
  const continuity = controls.get(`${isAlert ? "alert" : "rule"}:${rule.id}`);
  const types = rule.resource_types || (rule.resource_type ? [rule.resource_type] : []);
  const listed = types.filter((type) => plannedTypes.has(type));
  const details = [rule.description || "", describes(rule), rule.when ? `When ${sentence(rule.when)}` : "",
    rule.plugin && rule.settings ? `Uses settings ${JSON.stringify(rule.settings)}` : "",
    rule.scope && Object.keys(rule.scope).length ? `Applies to ${JSON.stringify(rule.scope)}` : ""].filter(Boolean).join("\n");
  const prevention = rule.preventive_control || (rule.remediation ? `Suggested follow-up · ${rule.remediation}` : "");
  return `<article class="record"><div class="record-title"><h4><span class="ref">${text(rule.id)}</span> ${text(rule.name || rule.id)}</h4>
    <span class="pill ${enabled ? "good" : "warn"}">${enabled ? "Enabled" : "Disabled"}</span></div>
    <p class="metadata">${text(labels(labelsFor(rule), "Uncategorized"))}${rule.categories_provisional ? " · Sample labels" : ""} · ${text(labels(types, isAlert ? "Matching events or tracked resources" : "Function-defined"))}</p>
    <p class="metadata">Last scan plan · ${text(execution + (listed.length && !isAlert ? ` · ${listed.join(", ")}` : ""))}<br>
    ${text(continuity ? `${continuity.enabled} of ${continuity.seen} snapshots enabled` : "No retained snapshot")}</p>
    <p class="detail">${text(details)}</p>${prevention ? `<p><b>Prevention</b> · ${text(prevention)}</p>` : ""}</article>`;
}

function combineFinding(prior, row) {
  if (!prior) return row;
  return { ...prior, ...row,
    resolved_at: prior.resolved_at || row.resolved_at,
    last_detected: [prior.last_detected, row.last_detected].filter(Boolean).sort().at(-1),
  };
}

export function findingOutcome(row, end) {
  const beforeEnd = (stamp) => stamp && Date.parse(stamp) <= Date.parse(end);
  if (beforeEnd(row.resolved_at)) return { state: "fixed", label: "Fixed by scan", at: row.resolved_at };
  if (beforeEnd(row.manual_at)) {
    if (row.manual_status === "SUPPRESSED") return { state: "suppressed", label: "Suppressed", at: row.manual_at };
    if (row.manual_status === "RESOLVED" && Date.parse(row.manual_at) >= Date.parse(row.last_detected || row.first_seen)) {
      return { state: "marked", label: "Marked fixed", at: row.manual_at };
    }
  }
  return { state: "open", label: "Open" };
}

function mergeIncidents(pages, start, end, category, rules) {
  const combined = new Map();
  for (const page of pages) for (const finding of page.findings || []) {
    if (category && !hasCategory(rules.get(finding.rule_id) || {}, category)) continue;
    const key = incidentKey(finding);
    combined.set(key, combineFinding(combined.get(key), finding));
  }
  const rows = [...combined.values()].filter((row) => Date.parse(row.first_seen) <= Date.parse(end) &&
    (Date.parse(row.first_seen) >= Date.parse(start) || Date.parse(findingOutcome(row, end).at) >= Date.parse(start)));
  return rows.sort((a, b) => b.first_seen.localeCompare(a.first_seen));
}

export function renderAuditReport(snapshot, evidence, incidents, causes, category, causeLookupFailed) {
  const today = snapshot.end.slice(0, 10), beginning = snapshot.start.slice(0, 10);
  const scopeLabel = category || "All categories";
  const scanRules = snapshot.rules.filter((rule) => hasCategory(rule, categoryKey(category || "")));
  const alerts = snapshot.alerts.filter((rule) => hasCategory(rule, categoryKey(category || "")));
  const allRules = new Map([...scanRules, ...alerts].map((rule) => [rule.id, rule]));
  const observed = new Set(snapshot.last_rules);
  const lastSaved = new Map(snapshot.last_saved_checks.map((r) => [r.id, r]));
  const plannedTypes = new Set(snapshot.last_types);
  const days = new Set(evidence.flatMap((page) => page.scan_days || []));
  const totalDays = 1 + Math.round((Date.parse(today) - Date.parse(beginning)) / 86400000);
  const partial = evidence.some((page) => page.partial || page.error || page.read_errors);
  const enabledEvidenceLimited = evidence.some((page) => page.audit_sampled || page.error || page.read_errors);
  const controls = new Map();
  for (const page of evidence) for (const [id, counts] of Object.entries(page.control_states || {})) {
    const previous = controls.get(id) || { seen: 0, enabled: 0 };
    controls.set(id, { seen: previous.seen + counts.seen, enabled: previous.enabled + counts.enabled });
  }
  const canConclude = !partial && days.size === totalDays;
  const newFindings = incidents.filter((row) => Date.parse(row.first_seen) >= Date.parse(snapshot.start));
  const outcomes = { open: 0, fixed: 0, marked: 0, suppressed: 0 };
  for (const row of newFindings) outcomes[findingOutcome(row, snapshot.end).state]++;
  const resolved = newFindings.filter((row) => findingOutcome(row, snapshot.end).state === "fixed" && Date.parse(row.resolved_at) >= Date.parse(row.first_seen));
  const times = resolved.map((row) => Date.parse(row.resolved_at) - Date.parse(row.first_seen)).sort((a, b) => a - b);
  const median = times.length ? duration((times[Math.floor((times.length - 1) / 2)] + times[Math.floor(times.length / 2)]) / 2) : "—";
  const byCause = new Map(causes.map((row) => [causeKey(row), row]));
  const changes = evidence.flatMap((page) => page.changes || []).filter((row) => !category || allRules.has(row.id)).sort((a,b) => b.at.localeCompare(a.at));
  const full = snapshot.last_full || {};
  const hasSamples = [...allRules.values()].some((rule) => rule.categories_provisional);
  const orders = [...newFindings, ...incidents.filter((row) => Date.parse(row.first_seen) < Date.parse(snapshot.start))];
  const findingRows = orders.slice(0, 250).map((row) => {
    const cause = byCause.get(causeKey(row));
    const rule = allRules.get(row.rule_id);
    const causeText = cause ? [utc(cause.at), cause.operations?.join(", ") || cause.operation, cause.actor,
      cause.fields?.join(", "), cause.time_source === "audit" ? "Audit attributed" : "Time observed by scan"].filter(Boolean).join(" · ") :
      "No corroborating change shown";
    const prevention = rule?.preventive_control || (rule?.remediation ? "Suggested follow-up · " + rule.remediation :
      "After confirming the cause, consider validating this setting before deployment or requiring change review.");
    const outcome = findingOutcome(row, snapshot.end);
    const elapsed = outcome.state === "fixed" || outcome.state === "marked" ? duration(Date.parse(outcome.at) - Date.parse(row.first_seen)) : "";
    const stateDate = outcome.at ? `<br>${esc(utc(outcome.at))}${elapsed ? ` · ${esc(elapsed)} from detection` : ""}` : "";
    const reportedEarlier = Date.parse(row.first_seen) < Date.parse(snapshot.start);
    return `<article class="record"><div class="record-title"><h4><span class="ref">${text(row.rule_id)}</span> ${text(row.rule_name)}</h4>
      <div><span class="pill">${text(row.severity)}</span> <span class="pill ${outcome.state}">${outcome.label}</span></div></div>
      <p><b>${text(row.resource_name || row.resource_id)}</b> <span class="metadata">${text([row.region, row.compartment_path].filter(Boolean).join(" · "))}</span></p>
      <p class="metadata">${text(labels(rule ? labelsFor(rule) : [], "Uncategorized"))}${rule?.categories_provisional ? " · Sample labels" : ""}${reportedEarlier ? " · Reported before this period" : ""}</p>
      <dl class="finding-meta"><div><dt>First reported</dt><dd>${esc(utc(row.first_seen))}</dd></div><div><dt>At period end</dt><dd>${outcome.label}${stateDate}</dd></div>
      <div><dt>Possible cause</dt><dd>${esc(causeText)}</dd></div><div><dt>Prevention or follow-up</dt><dd>${esc(prevention)}</dd></div></dl>
      ${outcome.state !== "fixed" && outcome.at && row.manual_reason ? `<p><b>Recorded reason</b> · ${text(row.manual_reason)}</p>` : ""}</article>`;
  });
  return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>OCI Config Guard Audit Report</title>
  <style>${reportStyle}</style><main>
  <header class="hero"><h1>OCI Config Guard<br>Audit Report</h1><p>Reporting period ${esc(beginning)} through ${esc(today)} UTC · ${esc(scopeLabel)}</p><p>Generated ${esc(utc(snapshot.generated_at || snapshot.end))}</p></header>
  <nav aria-label="Report sections"><a href="#results">Results</a><a href="#findings">Finding register</a><a href="#coverage">Scan evidence</a><a href="#controls">Control inventory</a></nav>
  <section id="results"><h2>Results at a glance</h2>
  <div class="metrics"><div class="metric total"><strong>${newFindings.length}</strong> Issues first reported</div><div class="metric open"><strong>${outcomes.open}</strong> Open</div><div class="metric fixed"><strong>${outcomes.fixed}</strong> Fixed by scan</div><div class="metric marked"><strong>${outcomes.marked}</strong> Marked fixed</div><div class="metric suppressed"><strong>${outcomes.suppressed}</strong> Suppressed</div></div>
  <p class="note">Each issue is counted once per detection episode, with one status at the end of the selected period. Median time to a scan-confirmed fix was <b>${esc(median)}</b>. Scan activity was recorded on <b>${days.size} of ${totalDays}</b> days.</p>
  <p>${newFindings.length ? "The total includes fixed, marked fixed, and suppressed issues." : canConclude ? "No new findings were observed in the reviewed records." : "No new findings were found in the available records. Evidence gaps prevent a conclusion for the full reporting period."}</p>
  ${hasSamples ? '<p class="callout">Sample category assignments are provisional and should be reviewed before using category totals as compliance evidence.</p>' : ""}
  ${!canConclude && newFindings.length ? '<p class="callout">Missing or incomplete scan evidence can limit the counts shown here.</p>' : ""}
  <p class="note">Manual actions use saved finding history. Older actions may be missing from that history. A scan-job record confirms scan activity for a day.</p></section>
  <section id="findings"><h2>Finding register</h2><p class="note">The most recent retained resource change in the 24 hours before detection is shown as a possible cause for up to 25 findings. The register can also show outcomes for issues first reported before the period.</p>
  ${causeLookupFailed ? '<p class="callout">Some related change lookups could not be completed.</p>' : ""}
  ${findingRows.join("") || "<p>No findings to list for this period.</p>"}
  ${incidents.length > 250 ? `<p>Showing ${findingRows.length} of ${incidents.length} finding episodes. The totals include all observed episodes first reported in the period.</p>` : ""}</section>
  <section id="coverage"><h2>Scan evidence</h2>
  <p><b>Configured schedule</b> · ${snapshot.schedule?.cron ? text(snapshot.schedule.cron) + " UTC" : "Unavailable"} · Last full scan started ${esc(utc(full.started_at))}.</p>
  <p><b>Last full scan</b> · ${full.run_id ? `${text(full.workers_finished)} of ${text(full.workers)} job result files found · ${text(full.failed_dispatch ?? "Unknown")} failed to dispatch` : "No full scan record available"}.</p>
  <p>Last event batch ${esc(utc(snapshot.last_event))} · <b>Regions in last full scan plan</b> · ${text(labels(snapshot.regions,"Unavailable"))}.</p>
  <p><b>Configured scan regions</b> · ${text(labels(snapshot.configured_regions, "Unavailable"))} · Change tracking ${snapshot.tracking_enabled ? "enabled" : "disabled"}.</p>
  <p><b>Resource types in last full scan plan</b> · ${text(labels(snapshot.last_types,"Unavailable"))}</p>
  <p><b>Change-tracked resource types</b> · ${text(labels(snapshot.tracked_types,"None"))}</p>
  <p><b>Change tracking scope</b> · ${text(JSON.stringify(snapshot.tracked_scope || {}))}</p>
  ${Array.isArray(full.warnings) && full.warnings.length ? `<p class="warn">Last full scan warnings · ${esc(full.warnings.join(" · "))}</p>` : ""}
  ${table(["Month (UTC)","Days with scan-job records","Finding files reviewed","Admin audit files","Evidence notes"],
    evidence.map((page) => [text(page.month), text(page.scan_days?.length ?? 0), text(page.finding_files_read ?? 0),
      text(page.audit_files ?? 0), text([page.error, page.partial ? "Finding history incomplete" : "",page.audit_sampled ? "Admin history unavailable or sampled" : "", page.read_errors ? `${page.read_errors} files could not be read` : "", !page.scan_days?.length ? "No scan-job records" : ""].filter(Boolean).join(" · "))]))}</section>
  <section id="controls"><h2>Control inventory</h2><p class="note">Current state comes from the saved configuration. Historical enablement uses the latest retained configuration snapshot per UTC day.</p>
  <h3>Configuration and custom function checks</h3><div class="control-list">${scanRules.map((rule) => controlCard(rule,observed,lastSaved,false,snapshot.tracking_enabled,plannedTypes,controls)).join("") || "<p>No checks in this category.</p>"}</div>
  <h3>Event and change alerts</h3><div class="control-list">${alerts.map((rule) => controlCard(rule,observed,lastSaved,true,snapshot.tracking_enabled,plannedTypes,controls)).join("") || "<p>No alerts in this category.</p>"}</div></section>
  <section><h2>Control state changes</h2><p class="note">${changes.length ? "Recorded adds, removals, and enable/disable changes from Admin activity." : "No control state changes were observed in the Admin activity reviewed."} ${enabledEvidenceLimited ? "Some Admin activity was unavailable or sampled." : "Continuity is limited to the retained Admin activity and scan records."}</p>
  ${table(["When","Control","Change","By"], changes.slice(0, 250).map((row) => [esc(utc(row.at)),text(row.id),
    text(row.op === "removed" ? "Removed" : row.enabled === false ? "Disabled" : row.op === "added" ? "Added" : row.enabled ? "Enabled" : "State changed"),text(row.by)]))}
  ${changes.length > 250 ? "<p>Showing the latest 250 observed control changes.</p>" : ""}</section>
  </main></html>`;
}

async function readMonth(api, month, range) {
  const summary = { month, findings: [], scan_days: [], changes: [], finding_files_read: 0, read_errors: 0 };
  const incidents = new Map();
  let cursor;
  try {
    do {
      const page = await api("POST", "report-evidence", { month, cursor, ...range });
      if (!cursor) {
        summary.scan_days = page.scan_days;
        summary.changes = page.changes;
        summary.audit_files = page.audit_files;
        summary.audit_sampled = page.audit_sampled;
        summary.control_states = page.control_states;
      }
      summary.finding_files_read += page.finding_files_read;
      summary.read_errors += page.read_errors;
      summary.partial ||= page.partial;
      for (const finding of page.findings) {
        const key = incidentKey(finding);
        incidents.set(key, combineFinding(incidents.get(key), finding));
      }
      if (cursor && page.next === cursor) throw new Error("The evidence listing stopped advancing.");
      cursor = page.next;
    } while (cursor);
  } catch (e) { summary.error = e.message; }
  summary.findings = [...incidents.values()];
  return summary;
}

async function readCauses(incidents) {
  const matches = [];
  let failed = false;
  const candidates = [...new Map(incidents.map((row) => [causeKey(row), row])).values()].slice(0, 25);
  for (let i = 0; i < candidates.length; i += 5) {
    const findings = candidates.slice(i, i + 5).map(({ resource_id, resource_type, first_seen }) => ({ resource_id, resource_type, first_seen }));
    const url = new URL("api/data", window.location.href);
    url.searchParams.set("part", "report-causes");
    url.searchParams.set("findings", JSON.stringify(findings));
    try {
      const response = await fetch(url, { credentials: "same-origin", redirect: "manual" });
      if (!response.ok) throw new Error("Change history is unavailable.");
      matches.push(...(await response.json()).matches);
    } catch { failed = true; }
  }
  return { matches, failed };
}

const isoDay = (date) => date.toISOString().slice(0, 10);

function defaultStart() {
  const today = new Date();
  const lastDay = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth() - 5, 0)).getUTCDate();
  return isoDay(new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth() - 6, Math.min(today.getUTCDate(), lastDay))));
}

export function useAuditReportJob(api) {
  const [status, setStatus] = useState(null);
  const running = useRef(false);
  const fileUrl = useRef("");
  const clear = () => {
    if (running.current) return;
    if (fileUrl.current) URL.revokeObjectURL(fileUrl.current);
    fileUrl.current = "";
    setStatus(null);
  };
  const download = async ({ start, end, category, categoryLabel }) => {
    if (running.current) return;
    clear();
    running.current = true;
    const startedAt = new Date().toISOString();
    const progress = (message) => setStatus({ state: "running", message, startedAt });
    progress("Reading report scope…");
    try {
      const range = { start_date: start, end_date: end };
      const snapshot = await api("GET", `audit-report?${new URLSearchParams(range)}`);
      const pages = [];
      for (let i = 0; i < snapshot.months.length; i += 2) {
        progress(`Reading evidence · ${i} of ${snapshot.months.length} months`);
        pages.push(...await Promise.all(snapshot.months.slice(i, i + 2).map((month) => readMonth(api, month, range))));
      }
      const rules = new Map(snapshot.rules.map((rule) => [rule.id, rule]));
      const incidents = mergeIncidents(pages, snapshot.start, snapshot.end, category, rules);
      if (pages.length && pages.every((page) => page.error && !page.finding_files_read)) throw new Error(pages[0].error);
      if (incidents.length) progress("Looking up related changes…");
      const { matches, failed } = await readCauses(incidents);
      const html = renderAuditReport(snapshot, pages, incidents, matches, categoryLabel || category, failed);
      const url = URL.createObjectURL(new Blob([html], { type: "text/html;charset=utf-8" }));
      fileUrl.current = url;
      const filename = `oci-config-guard-audit-${start}-to-${end}.html`;
      const link = document.createElement("a");
      link.href = url; link.download = filename;
      document.body.append(link); link.click(); link.remove();
      setStatus({ state: "ready", url, filename });
    } catch (e) {
      setStatus({ state: "failed", message: e.message });
    } finally { running.current = false; }
  };
  return { status, download, clear };
}

export function AuditReportStatus({ job, showProgress }) {
  const status = job.status;
  if (!status || (status.state === "running" && !showProgress)) return null;
  return <div className="report-notice">
    {status.state === "running" ? <Pending startedAt={status.startedAt}>{status.message}</Pending> : <>
      {status.state === "ready" ? <><span role="status">Audit report ready.</span>
        <a className="btn report-download" href={status.url} download={status.filename}>
          <svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
            <path d="M12 3v12m-4-4 4 4 4-4M4 16v4h16v-4" />
          </svg>
          Download again
        </a></> :
        <span className="err" role="alert">Report download failed. {status.message}</span>}
      <button type="button" className="btn ghost" onClick={job.clear}>Dismiss</button>
    </>}
  </div>;
}

export default function AuditReport({ job, category, categoryLabel }) {
  const today = isoDay(new Date());
  const [start, setStart] = useState(defaultStart);
  const [end, setEnd] = useState(() => isoDay(new Date()));
  const [preset, setPreset] = useState("");
  const valid = start && end && start <= end && end <= today;
  const progress = job.status?.state === "running" && job.status;
  const selectRange = (value) => {
    setPreset(value);
    if (!value) return;
    const first = new Date(`${today}T00:00:00Z`);
    first.setUTCDate(first.getUTCDate() - Number(value) + 1);
    setStart(isoDay(first)); setEnd(today);
  };
  return <div className="report-controls">
    <label>Quick range <select aria-label="Quick range" value={preset} onChange={(e) => selectRange(e.target.value)} disabled={!!progress}>
      <option value="">Custom dates</option>
      {[1, 7, 15, 30, 90].map((days) => <option key={days} value={days}>Last {days} {days === 1 ? "day" : "days"}</option>)}
    </select></label>
    <label>Start date <input type="date" value={start} max={end || today} disabled={!!progress} onChange={(e) => { setStart(e.target.value); setPreset(""); }} required /></label>
    <label>End date <input type="date" value={end} min={start || undefined} max={today} disabled={!!progress} onChange={(e) => { setEnd(e.target.value); setPreset(""); }} required /></label>
    <span className="mute">Dates in UTC</span>
    <ActionButton className="btn" pending={!!progress} startedAt={progress?.startedAt} working={progress?.message || "Preparing report…"}
      onClick={() => job.download({ start, end, category, categoryLabel })} disabled={!valid}>Download Report</ActionButton>
    {start && end && !valid && <span className="err" role="alert">Choose a start date on or before the end date, up to today.</span>}
  </div>;
}
