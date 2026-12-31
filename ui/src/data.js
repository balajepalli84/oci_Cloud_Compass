// Data layer: three interchangeable sources (bucket read-only links, a downloaded folder, built-in demo)
// and the model builders. Nothing is stored anywhere; everything is derived in the browser.

export const SEV = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
const ROOTS = ["findings", "activity", "summaries", "state", "runs", "config", "event-runs", "changes", "baseline"];

export function runTime(runId) {
  const m = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z/.exec(runId || "");
  return m ? `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z` : null;
}
export const fmt = (t) => (t ? new Date(t).toLocaleString() : "");
export const parseJsonl = (txt) => txt.split("\n").filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);

// ---------------------------------------------------------------- sources
// A source is { label, list(prefix) -> [name], read(name) -> text }.
export function parSource(parUrl, label) {
  // parUrl: .../p/<token>/n/<namespace>/b/<bucket>/o/   (read + list pre-authenticated request on the bucket)
  const base = parUrl.trim().replace(/\/?$/, "/");
  return {
    label,
    async list(prefix) {
      const names = []; let start = null;
      for (;;) {
        const u = `${base}?prefix=${encodeURIComponent(prefix)}&limit=1000&fields=name${start ? `&start=${encodeURIComponent(start)}` : ""}`;
        const r = await fetch(u);
        if (!r.ok) throw new Error(`List failed (${r.status}). Is the link a bucket-level read PAR that allows listing?`);
        const j = await r.json();
        names.push(...(j.objects || []).map((o) => o.name));
        start = j.nextStartWith; if (!start) break;
      }
      return names;
    },
    async read(name) {
      const r = await fetch(base + name.split("/").map(encodeURIComponent).join("/"));
      if (!r.ok) throw new Error(`Read failed (${r.status}): ${name}`);
      return r.text();
    },
  };
}

export function folderSource(files, label = "folder") {
  const map = new Map();
  for (const f of files) {
    const parts = (f.webkitRelativePath || f.name).split("/");
    const i = parts.findIndex((p) => ROOTS.includes(p));
    if (i >= 0) map.set(parts.slice(i).join("/"), f);
  }
  return {
    label, size: map.size,
    async list(prefix) { return [...map.keys()].filter((k) => k.startsWith(prefix)); },
    async read(name) { return map.get(name).text(); },
  };
}

export function mergeSources(a, b) {
  return {
    label: [a?.label, b?.label].filter(Boolean).join(" + "),
    async list(prefix) { const x = await Promise.all([a, b].filter(Boolean).map((s) => s.list(prefix))); return x.flat(); },
    async read(name) {
      for (const s of [a, b].filter(Boolean)) { try { return await s.read(name); } catch { /* try next */ } }
      throw new Error("not found: " + name);
    },
  };
}

async function pool(items, n, fn) {
  const out = []; let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
    while (i < items.length) { const k = i++; out[k] = await fn(items[k], k); }
  }));
  return out;
}

// ---------------------------------------------------------------- loading
export async function loadAll(src, { days = 14, onProgress = () => {} } = {}) {
  const since = new Date(Date.now() - days * 864e5).toISOString().slice(0, 10);
  onProgress("Listing objects…");
  const [fAll, cAll, aAll] = await Promise.all([src.list("findings/"), src.list("changes/"), src.list("activity/")]);
  const fNames = fAll.filter((n) => n.endsWith(".jsonl") && (/dt=(\d{4}-\d{2}-\d{2})/.exec(n)?.[1] || "") >= since);
  const cNames = cAll.filter((n) => n.endsWith(".json"));
  const aNames = aAll.filter((n) => n.endsWith(".json") && (/dt=(\d{4}-\d{2}-\d{2})/.exec(n)?.[1] || "") >= since);
  let done = 0; const total = fNames.length + cNames.length + aNames.length;
  const tick = () => { done++; if (done % 10 === 0 || done === total) onProgress(`Loading ${done} / ${total}`); };
  const findingRows = (await pool(fNames, 8, async (n) => { const t = await src.read(n); tick(); return parseJsonl(t); })).flat();
  const changeRows = (await pool(cNames, 8, async (n) => { const t = await src.read(n); tick(); try { return JSON.parse(t); } catch { return null; } })).filter(Boolean);
  const actRows = (await pool(aNames, 8, async (n) => { const t = await src.read(n); tick(); try { return JSON.parse(t); } catch { return null; } })).filter(Boolean);
  return buildModel(findingRows, changeRows, actRows);
}

// ---------------------------------------------------------------- model
export function buildModel(findingRows, changeRows, activityRows = []) {
  const byKey = new Map();
  for (const r of findingRows) {
    if (!r.key) continue;
    let f = byKey.get(r.key);
    if (!f) { f = { key: r.key, events: [] }; byKey.set(r.key, f); }
    f.events.push({ run_id: r.run_id, time: runTime(r.run_id) || r.resolved_at || r.first_seen, status: r.status || "OPEN", row: r });
  }
  const findings = [];
  for (const f of byKey.values()) {
    f.events.sort((a, b) => (a.run_id || "").localeCompare(b.run_id || ""));
    const last = f.events[f.events.length - 1];
    const meta = [...f.events].reverse().find((e) => e.row.message) ?.row || last.row;
    const firstSeen = f.events.map((e) => e.row.first_seen).filter(Boolean).sort()[0] || f.events[0].time;
    const resolvedAt = last.status === "RESOLVED" ? last.row.resolved_at || last.time : null;
    // collapse consecutive identical statuses into segments
    const segs = [];
    for (const e of f.events) {
      const s = segs[segs.length - 1];
      const st = e.status === "NEW" ? "OPEN" : e.status;
      if (s && s.status === st) { s.to = e.time; s.runs++; } else segs.push({ status: st, from: e.time, to: e.time, runs: 1, first_run: e.run_id });
    }
    findings.push({
      key: f.key, rule_id: meta.rule_id, rule_name: meta.rule_name, severity: meta.severity, resource_type: meta.resource_type,
      resource_id: meta.resource_id, resource_name: meta.resource_name, region: meta.region, compartment_path: meta.compartment_path, compartment_id: meta.compartment_id,
      message: meta.message, remediation: meta.remediation, description: meta.description, details: meta.details,
      status: last.status === "NEW" ? "OPEN" : last.status, firstSeen, lastSeen: last.time, resolvedAt, events: f.events, segments: segs,
    });
  }

  // change records; attribution addenda are merged into their change
  const changes = new Map(); const attrib = [];
  for (const c of changeRows) {
    if (c.kind === "attribution") attrib.push(c); else if (c.kind === "change" && c.resource?.id) changes.set(c.change_id, { ...c });
  }
  for (const a of attrib) {
    const c = changes.get(a.change_id);
    if (c) { c.changed_at = a.changed_at; c.actor = a.actor; c.time_source = a.time_source; c.audit_events = a.audit_events; }
  }
  const changeList = [...changes.values()].sort((a, b) => (b.changed_at || "").localeCompare(a.changed_at || ""));
  const activity = foldActivity(activityRows);
  return finishModel(findings, changeList, {}, activity);
}

export function resourceRegion(id, type, region, home) {
  const [prefix, kind, realm, location] = String(id).split(".");
  const global = prefix === "ocid1" && realm && location === "" ||
    ["compartment", "tenancy", "iam_user", "iam_group", "iam_policy", "iam_dynamic_group"].includes(type);
  return global && home ? home : region;
}

export function findingMilestones(findings = []) {
  return findings.flatMap(f => {
    const label = [f.rule_id, f.rule_name].filter(Boolean).join(" ") || "Finding";
    const entries = [[f.firstSeen, "First seen"], [f.resolvedAt, "Resolved"]];
    return entries.filter(([at]) => at && Number.isFinite(Date.parse(at)))
      .map(([at, action]) => ({ t: at, milestone: label + " · " + action, key: f.key + action }));
  });
}

// Resources are the union of finding resources and changed resources.
export function finishModel(findings, changeList, extra = {}, activity = []) {
  const home = health.home_region;
  if (home) {
    findings = findings.map(f => ({ ...f, region: resourceRegion(f.resource_id, f.resource_type, f.region, home) }));
    const normalize = row => {
      const r = row.resource;
      return r ? { ...row, resource: { ...r, region: resourceRegion(r.id, r.resource_type, r.region, home) } } : row;
    };
    changeList = changeList.map(normalize);
    activity = activity.map(normalize);
  }
  const res = new Map();
  const touch = (id, base) => { if (!res.has(id)) res.set(id, { id, name: base.name, resource_type: base.resource_type, region: base.region, compartment_path: base.compartment_path, findings: [], changes: [], activity: [] }); return res.get(id); };
  for (const f of findings) if (f.resource_id) touch(f.resource_id, { name: f.resource_name, resource_type: f.resource_type, region: f.region, compartment_path: f.compartment_path }).findings.push(f);
  for (const c of changeList) if (c.resource?.id) touch(c.resource.id, c.resource).changes.push(c);
  for (const a of activity) if (a.resource?.id) {
    const kind = a.resource.id.split(".")[1];
    const type = { compartment: "compartment", user: "iam_user", group: "iam_group", networksecuritygroup: "network_security_group" }[kind] || a.category;
    const r = touch(a.resource.id, { name: a.resource.name, resource_type: type, region: a.resource.region || a.region,
      compartment_path: a.compartment_path || a.resource.compartment_path });
    r.name ||= a.resource.name;
    r.region ||= a.resource.region || a.region;
    r.compartment_path ||= a.compartment_path || a.resource.compartment_path;
    r.activity.push(a);
  }
  const compPath = new Map();
  for (const f of findings) if (f.compartment_id && f.compartment_path) compPath.set(f.compartment_id, f.compartment_path);
  for (const c of changeList) if (c.resource?.compartment_id && c.resource.compartment_path) compPath.set(c.resource.compartment_id, c.resource.compartment_path);
  for (const a of activity) a.compartment_path = a.compartment_path || compPath.get(a.resource?.compartment_id) || "unknown";
  const resources = [...res.values()];
  for (const r of resources) {
    r.openFindings = r.findings.filter((f) => f.status === "OPEN").length;
    r.worst = r.findings.filter((f) => f.status === "OPEN").reduce((m, f) => Math.max(m, SEV[f.severity] ?? 0), -1);
    r.lastChange = r.changes[0]?.changed_at || null;
  }
  return { findings, changes: changeList, activity, resources, loadedAt: new Date().toISOString(), ...extra };
}

// Live mode: the page is served by the gateway, so the API is next to it (relative URL, no CORS).
export const apiUrl = path => {
  const base = new URL(window.location.href);
  if (/\/(admin|viewer)$/.test(base.pathname)) base.pathname += "/";
  return new URL(path, base).toString();
};
let health = {};
export const adminSettings = () => health.admin || null;      // sign-in settings for the Admin tab, when deployed
export const finopsTabEndpoint = () => health.finops_tab_endpoint || "";
export const supportsFindingSearch = () => health.current_findings && health.finding_search;
export const supportsIndexedHistory = () => Boolean(health.indexed_history);
export const lookupPage = (params) => getPart(new URLSearchParams(params));

const FINDINGS_REQUEST_MS = 25000;

async function fetchViewerRead(url, current = () => true, signal) {
  for (let attempt = 0; ; attempt++) {
    if (!current()) throw new DOMException("Viewer request was superseded.", "AbortError");
    const response = await fetch(url, { signal });
    if (response.status !== 429 || attempt === 3) return response;
    const retryAfter = response.headers.get("Retry-After");
    const serverDelay = retryAfter ?
      (/^\d+$/.test(retryAfter) ? Number(retryAfter) * 1000 : Date.parse(retryAfter) - Date.now()) : 0;
    if (serverDelay > 30000) return response;
    const delay = Math.max(1000 * 2 ** attempt, serverDelay || 0) + Math.random() * 350;
    if (response.body) response.body.cancel().catch(() => {});
    await new Promise((resolve, reject) => {
      const abort = () => {
        clearTimeout(timer);
        reject(signal.reason);
      };
      const timer = setTimeout(() => {
        signal?.removeEventListener("abort", abort);
        resolve();
      }, delay);
      if (signal?.aborted) abort();
      else signal?.addEventListener("abort", abort, { once: true });
    });
  }
}

export async function apiAvailable() {
  if (window.location.protocol === "file:") return false;
  const embedded = globalThis.document?.getElementById("compass-capabilities");
  if (embedded) {
    try {
      const settings = JSON.parse(embedded.textContent);
      if (settings?.ok === true) { health = settings; return true; }
    } catch { /* Older and standalone viewers use the health endpoint. */ }
  }
  try { const r = await fetchViewerRead(apiUrl("api/health")); health = r.ok ? await r.json() : {}; return r.ok && health.ok === true; } catch { return false; }
}
async function getPart(qs, current, timeout, signal = timeout ? AbortSignal.timeout(timeout) : undefined) {
  try {
    const r = await fetchViewerRead(apiUrl(`api/data?${qs}`), current, signal);
    const html = r.headers?.get("Content-Type")?.includes("text/html");
    if (r.status === 401 || (r.redirected && html)) {
      throw new Error("Sign in again to load Compass data.");
    }
    if (!r.ok) {
      let why = ""; try { why = (await r.json()).error || ""; } catch { /* body is not JSON */ }
      const error = new Error(`API returned ${r.status}${why ? ": " + why : ""}`);
      error.status = r.status;
      error.invalidCursor = r.status === 400 && why === "Invalid cursor.";
      throw error;
    }
    if (html) {
      throw new Error("Compass received a web page instead of data.");
    }
    return await r.json();
  } catch (error) {
    if (signal?.aborted) throw Object.assign(new Error("Findings took too long to load. Reload the page to retry."), {timedOut:true});
    throw error;
  }
}

export async function loadResourceHistoryPage(id, part, previous, signal) {
  const timeout = AbortSignal.timeout(25000);
  const requestSignal = AbortSignal.any([timeout, signal]);
  const qs = new URLSearchParams({ part, by: "resource", value: id, days: "all", limit: 25,
    cursor: previous?.next ?? 0, after: previous?.after || "" });
  try {
    const [result, settings] = await Promise.all([
      getPart(qs, undefined, undefined, requestSignal),
      part === "activity" && (previous?.settings || getPart("part=activity-settings", undefined, undefined, requestSignal)),
    ]);
    if (result.next !== null && (!result.after || previous?.after === result.after)) {
      throw new Error("History could not advance.");
    }
    return { ...result, rows: [...(previous?.rows || []), ...result.rows], settings };
  } catch (error) {
    if (timeout.aborted) throw new Error("Resource history took too long to load.");
    throw error;
  }
}


// Opaque PAR IDs can contain '+', '/', and '='. Keep them intact across gateway query decoding.
function historyKey(key) {
  return btoa(Array.from(new TextEncoder().encode(key), byte => String.fromCharCode(byte)).join(""))
    .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export async function loadFindingEvidence(key, scan) {
  const qs = new URLSearchParams({ part: "finding-evidence", key64: historyKey(key), source: scan.source, at: scan.at || scan.to || "", resolved: scan.status === "RESOLVED" ? "1" : "0" });
  return (await getPart(qs)).evidence;
}

export function loadFindingChecks(key, before = "") {
  return getPart(new URLSearchParams({ part: "finding-checks", key64: historyKey(key), before }));
}

const scanOrder = (a, b) => (a.first_run || "").localeCompare(b.first_run || "") || Date.parse(a.from) - Date.parse(b.from);
export const HISTORY_PAGE_SIZE = 50;
export const CHANGES_INITIAL_LIMIT = 200;
export const FINDINGS_INITIAL_LIMIT = HISTORY_PAGE_SIZE * 3;

export function mergeFindingHistory(all, observations) {
  const page = new Map();
  for (const o of observations) {
    if (!page.has(o.key)) page.set(o.key, []);
    page.get(o.key).push(o);
  }
  for (const [key, rows] of page) {
    const f = all.get(key) || { key, segments: [], metaRun: "", lastRun: "", firstSeen: null };
    const segments = [...f.segments];
    for (const { run, at, resolved, status = resolved ? "RESOLVED" : "OPEN", first, meta, source, has_evidence } of rows) {
      if (!f.metadata || (meta.message && (!f.metadata.message || run > f.metaRun))) {
        f.metadata = meta;
        f.metaRun = run;
      }
      if (!f.lastSeen || run > f.lastRun || (run === f.lastRun && Date.parse(at) > Date.parse(f.lastSeen))) {
        f.lastRun = run;
        f.lastSeen = at;
        f.status = status;
        f.resolvedAt = status === "RESOLVED" ? at : null;
        f.state = meta.state;
      }
      if ((first || at) && (!f.firstSeen || Date.parse(first || at) < Date.parse(f.firstSeen))) f.firstSeen = first || at;
      segments.push({ from: at, to: at, first_run: run, last_run: run, status, runs: 1,
        source: has_evidence ? source : null });
    }
    segments.sort(scanOrder);
    f.segments = [];
    for (const s of segments) {
      const last = f.segments.at(-1);
      if (last?.status === s.status) {
        if (s.last_run >= last.last_run) { last.to = s.to; last.last_run = s.last_run; }
        last.runs += s.runs;
      } else f.segments.push({ ...s });
    }
    all.set(key, f);
  }
}

function historyFinding(f, rules, manualStates) {
  const row = observedFinding(f, rules, manualStates);
  const rule = rules[f.metadata.rule_id] || {};
  const disabled = rule.disabled && ["OPEN","NEW"].includes(row.status);
  const notes = (rule.disable_events || []).filter(event => {
    const at = Date.parse(event.at);
    if (Date.parse(f.firstSeen) > at) return false;
    const segment = (f.segments || []).filter(s => Date.parse(s.from) <= at).at(-1);
    if (segment && !["OPEN","NEW"].includes(segment.status)) return false;
    const prior = (row.manual_history || []).filter(h => Date.parse(h.at) <= at).at(-1);
    if (["suppressed","resolved"].includes(prior?.action) && !(prior.expires_on && Date.parse(prior.expires_on) <= at)) return false;
    return segment || disabled;
  }).map(event => ({...event, action:"Rule disabled"}));
  return {...row, status:disabled ? "DISABLED" : row.status,
    manual_history:[...(row.manual_history || []), ...notes].sort((a,b)=>Date.parse(a.at)-Date.parse(b.at))};
}

function observedFinding(f, rules, manualStates) {
  const r = rules[f.metadata.rule_id] || {};
  const row = { ...f.metadata, key: f.key, state: f.state, status: f.status, firstSeen: f.firstSeen,
    lastSeen: f.lastSeen, resolvedAt: f.resolvedAt, segments: f.segments,
    remediation: r.remediation || f.metadata.remediation, description: r.description, logic: r.logic, references: r.references,
    categories: r.categories || [], categories_provisional: r.categories_provisional };
  const item = manualStates[f.key];
  if (!item || item.state === "CLEARED") return {...row, manual_history:item?.history || []};
  const { owner, ticket, history, ...status } = item;
  row.manual_history = history ? [...history] : item.at ? [{ at: item.at, by: item.by, action: "suppressed", reason: item.reason }] : [];
  if (row.status === "RESOLVED" || item.state === "CLEARED") return row;
  if (item.state === "RESOLVED") {
    if (row.status !== "OPEN") return row;
    if (Date.parse(row.lastSeen) > Date.parse(item.at)) {
      row.manual_history.push({ at: row.lastSeen, by: "scan", action: "found again, reopened" });
    } else Object.assign(row, { status: "RESOLVED", resolvedAt: item.at, resolution: status });
  } else if (item.expires_on && item.expires_on <= new Date().toISOString().slice(0, 10)) {
    row.manual_history.push({ at: item.expires_on + "T00:00:00Z", action: "exception expired, reopened" });
  } else Object.assign(row, { scanStatus: row.status, status: "SUPPRESSED", suppression: status });
  return row;
}

export async function loadSuppressedFindings(days,view="SUPPRESSED") {
  if (!health.current_findings) return [];
  const data = await getPart(new URLSearchParams({ part: "suppressed-findings", view, days: days || "all" }), undefined, FINDINGS_REQUEST_MS);
  return data.current.map((f) => historyFinding(f, data.rules, data.manual));
}

export const directFinopsPresets = () => Boolean(health.finops_direct);

export async function loadOverviewSnapshot(summaryOnly = false, signal) {
  if (summaryOnly && health.overview_direct) {
    const response = await fetchViewerRead(apiUrl("api/snapshots/overview"), undefined, signal);
    if (response.ok && !response.redirected) {
      const summary = await response.json();
      // Manual exceptions can expire at midnight even when a scan hasn't run yet.
      if (Array.isArray(summary.groups) && (!summary.expires_on || summary.expires_on > new Date().toISOString().slice(0, 10))) return summary;
    } else if (response.status === 401 || response.status === 403 || response.redirected) {
      throw new Error("Sign in again to load Compass data.");
    }
  }
  for (let attempt = 0; attempt < 2; attempt++) {
    const query = new URLSearchParams({ part: "overview", paged: "1" });
    const snapshot = await getPart(query, undefined, undefined, signal);
    query.set("version", snapshot.built_at);
    try {
      let offset = snapshot.next;
      while (offset != null) {
        query.set("offset", String(offset));
        const page = await getPart(query, undefined, undefined, signal);
        if (page.next != null && page.next <= offset) throw new Error("Overview pagination did not advance.");
        snapshot.findings.push(...page.findings);
        offset = page.next;
      }
      return snapshot;
    } catch (error) {
      if (attempt || error.status !== 409) throw error;
    }
  }
}

export function canLoadFindingByKey() {
  return Boolean(health.current_findings);
}

export async function loadExactResource(id, days, signal, onProgress, findingsOnly=false) {
  const params = {days: days || "all"};
  const parts = {findings:{rows:[],meta:{days,rules:{}}}, changes:[], activity:[]};
  const pending = new Set(findingsOnly ? ["findings"] : Object.keys(parts));
  const failures = {};
  function publish() {
    if (!signal.aborted) onProgress?.({parts:{...parts},pending:[...pending],failures:{...failures}});
  }
  async function pages(part) {
    const findings = part === "findings";
    const query = new URLSearchParams({...params, part, ...(findings
      ? {resource:id, current:"1", history:"1"} : {by:"resource", value:id, limit:"200"})});
    const rows = [];
    let rules = {};
    for (;;) {
      const pageSignal = AbortSignal.any([signal, AbortSignal.timeout(25000)]);
      let page;
      try { page = await getPart(query, undefined, undefined, pageSignal); }
      catch (error) {
        if (!signal.aborted && pageSignal.aborted) throw Error("The request timed out.");
        throw error;
      }
      if (findings) {
        if (!query.has("after")) rules = page.rules;
        rows.push(...page.current.map(f => historyFinding(f, rules, page.manual)));
        parts.findings = {rows:[...rows],meta:{days,rules}};
      } else {
        rows.push(...page.rows);
        parts[part] = part==="changes" ? foldChanges(rows) : foldActivity(rows);
      }
      if (page.next == null) break;
      publish();
      const after = findings ? page.next.after : page.after;
      if (!after || after === query.get("after")) throw new Error("Resource search could not advance.");
      query.set("after", after);
      if (!findings) query.set("cursor", String(page.next));
    }
  }
  await Promise.all([...pending].map(async part=>{
    try { await pages(part); }
    catch (error) { failures[part]=error.message; }
    finally { pending.delete(part); publish(); }
  }));
  return parts;
}

export async function loadFindingByKey(key) {
  const data = await getPart(new URLSearchParams({ part: "findings", history: "1", current: "1", key }));
  return historyFinding(data.current[0], data.rules, data.manual);
}

// Retry the same read once. Never advance the cursor on a failed request.
async function readFindingPage(query, current) {
  try {
    return await getPart(query, current, FINDINGS_REQUEST_MS);
  } catch (error) {
    if (!current() || !(error.timedOut || error instanceof TypeError ||
        [408, 502, 503, 504].includes(error.status))) throw error;
    return getPart(query, current, FINDINGS_REQUEST_MS);
  }
}

function fetchFindingHistory(days, publish, current, stream, findingLimit, findingSearch) {
  const rows = new Map(), manualStates = Object.create(null);
  const firstPage = findingSearch?.view ? HISTORY_PAGE_SIZE : FINDINGS_INITIAL_LIMIT;
  let restarted = false;
  let rules = {}, cursor = {}, target = Math.max(firstPage, findingLimit || 0), inFlight, prepared = false;
  const show = (state, error) => {
    const visible = [];
    for (const f of rows.values()) {
      if (visible.length === target) break;
      visible.push(historyFinding(f, rules, manualStates));
    }
    publish("findings", { rows: visible, meta: { days, rules, prepared, findingSearch } }, {
      state, error, loaded: visible.length, more: cursor !== null || rows.size > target,
      loadMore: (count = HISTORY_PAGE_SIZE) => {
        if (!inFlight) {
          target = visible.length + count;
          inFlight = load(true).finally(() => { inFlight = undefined; });
        }
        return inFlight;
      },
    });
  };
  const load = async (progressive) => {
    try {
      if (rows.size && progressive && cursor && rows.size < target) show("loading");
      let lastPublished = 0;
      while (cursor && rows.size < target && current("findings")) {
        const qs = new URLSearchParams({ part: "findings", history: "1", days: days || "all", ...cursor });
        if (health.current_findings) {
          qs.set("current", "1");
          qs.set("limit", String(target - rows.size));
        }
        if (findingSearch) {
          qs.set("search", "1");
          for (const [field, value] of Object.entries(findingSearch)) if (value) qs.set(field, value);
        }
        let d;
        try {
          d = await readFindingPage(qs, () => current("findings"));
        } catch (error) {
          if (!error.invalidCursor || !cursor.page || restarted || !current("findings")) throw error;
          restarted = true;
          cursor = {};
          rows.clear();
          for (const key of Object.keys(manualStates)) delete manualStates[key];
          rules = {};
          prepared = false;
          continue;
        }
        if (!current("findings")) return;
        if (d.rules && !cursor.page && !cursor.day && !cursor.after && !cursor.offset) rules = d.rules;
        Object.assign(manualStates, d.manual);
        if (d.current) {
          prepared = true;
          for (const finding of d.current) if (!["HRA-1.1","HRA-1.2","PA-1.1","PA-1.2"].includes(finding.metadata?.rule_id)) rows.set(finding.key, finding);
        } else {
          mergeFindingHistory(rows, d.observations);
        }
        if (d.next && ["after", "offset", "day", "page"].every((key) => cursor[key] === d.next[key])) throw new Error("Findings history could not advance. Refresh to retry.");
        cursor = d.next && { anchor: d.anchor, ...d.next };
        if (cursor && rows.size < target && progressive && Date.now() - lastPublished > 650) {
          show("loading");
          lastPublished = Date.now();
        }
      }
      if (current("findings")) { show("ready"); return true; }
    } catch (error) {
      if (current("findings")) {
        if (progressive) show("error", error.message);
        else publish("findings", null, { state: "error", error: error.message });
        return false;
      }
    }
  };
  inFlight = load(stream).finally(() => { inFlight = undefined; });
  return inFlight;
}
// Change records and their attribution addenda arrive as separate objects, possibly in different chunks: merge by change id.
export function foldChanges(rows) {
  const changes = new Map(); const attrib = [];
  for (const c of rows) { if (c.kind === "attribution") attrib.push(c); else if (c.kind === "change" && c.resource?.id) changes.set(c.change_id, { ...c }); }
  for (const a of attrib) { const c = changes.get(a.change_id); if (c) { c.changed_at = a.changed_at; c.actor = a.actor; c.time_source = a.time_source; c.audit_events = a.audit_events; } }
  return [...changes.values()].sort((a, b) => (b.changed_at || "").localeCompare(a.changed_at || ""));
}
export function foldActivity(rows) {
  const seen = new Map();
  for (const a of rows) {
    if (a.kind !== "activity") continue;
    const key = a.event_id || JSON.stringify(a);
    if (a.source === "audit-log" || seen.get(key)?.source !== "audit-log") seen.set(key, a);
  }
  return [...seen.values()].sort((a, b) => (b.event_time || "").localeCompare(a.event_time || ""));
}
// Loads findings, change history and activity as three independent streams. `publish(part, value, info)` is called as soon as
// data is available, chunk by chunk (stream: false publishes only when a part is complete,
// which is what a background refresh wants so the screen does not flicker).
export function streamApi(days, publish, { only = ["findings", "changes", "activity"], stream = true, current = () => true, findingLimit, findingSearch } = {}) {
  const fail = (name) => (e) => {
    if (current(name)) publish(name, null, { state: "error", error: String(e.message || e) });
  };
  const jobs = [];
  const windowDays = days || "all";
  if (only.includes("findings")) jobs.push(fetchFindingHistory(days, publish, current, stream, findingLimit, findingSearch));
  for (const name of ["changes", "activity"]) {
    if (!only.includes(name)) continue;
    const fold = name === "changes" ? foldChanges : foldActivity;
    jobs.push((async () => {
      let rows = [], cursor = 0, after = "";
      const settings = name === "activity" ? getPart("part=activity-settings", () => current(name))
        .then((data) => { if (current(name)) publish("activity-settings", data, {}); }).catch(() => {}) : undefined;
      let pending = null;
      const nextPage = async () => {
        if (!current(name)) return;
        const limit = health.indexed_history && name === "changes" ? CHANGES_INITIAL_LIMIT :
          after ? 300 : HISTORY_PAGE_SIZE;
        const qs = new URLSearchParams({ part: name, days: windowDays, cursor, limit, after });
        const d = await getPart(qs, () => current(name));
        if (!current(name)) return;
        rows = rows.concat(d.rows);
        const done = d.next === null;
        if (!done && cursor === d.next && after === (d.after || "")) throw new Error("History could not advance. Refresh to retry.");
        cursor = d.next;
        after = d.after || "";
        if (stream || done || health.indexed_history) publish(name, fold(rows), {
          state: done || health.indexed_history ? "ready" : "loading", loaded: rows.length, total: d.total,
          loadMore: !done && health.indexed_history ? loadMore : undefined,
        });
      };
      const loadMore = () => {
        if (!pending && current(name) && cursor !== null) {
          pending = nextPage().catch(fail(name)).finally(() => { pending = null; });
        }
        return pending;
      };
      do {
        await nextPage();
      } while (!health.indexed_history && current(name) && cursor !== null);
      await settings;
    })().catch(fail(name)));
  }
  return Promise.all(jobs);
}
export async function loadApi(days) {
  const r = await fetchViewerRead(apiUrl(`api/data?days=${days}`));
  if (!r.ok) {
    let why = ""; try { why = (await r.json()).error || ""; } catch { /* body is not JSON */ }
    throw new Error(`API returned ${r.status}${why ? ": " + why : ""}`);
  }
  const d = await r.json();
  for (const f of d.findings) { const r = (d.rules || {})[f.rule_id] || {}; f.remediation = r.remediation; f.description = r.description; f.logic = r.logic; f.references = r.references; f.categories = r.categories || []; f.categories_provisional = r.categories_provisional; }
  return finishModel(d.findings, d.changes, { generatedAt: d.generated_at, truncated: d.truncated, days: d.days }, d.activity || []);
}

export async function loadTimelineWindow(start, end, current, publish) {
  await Promise.all(["changes", "activity"].map(async part => {
    const fold = part === "changes" ? foldChanges : foldActivity;
    const rows = [];
    let after = "", cursor = 0, folded = [];
    try {
      while (current()) {
        const result = await getPart(new URLSearchParams({ part, start, end, after, cursor, limit: 150 }), current);
        if (!current()) return;
        if (result.next !== null && (!result.after || after === result.after)) throw new Error("History could not advance.");
        rows.push(...result.rows);
        folded = fold(rows);
        publish(part, folded, result.next === null);
        if (result.next === null) return;
        after = result.after;
        cursor = result.next;
      }
    } catch (e) {
      if (current()) publish(part, folded, true, part + ": " + e.message);
    }
  }));
}
