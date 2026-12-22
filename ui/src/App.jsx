import {Intelligence} from "./Intelligence.jsx";
import DependencyMap from "./DependencyMap.jsx";
import {demoResources,drill} from "./dependencies.js";
import ResizableTable from "./ResizableTable.jsx";
import writeXlsxFile from 'write-excel-file';
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { CloudAdvisor } from "./CloudAdvisor.jsx";
import { FINDINGS_INITIAL_LIMIT, HISTORY_PAGE_SIZE, SEV, loadAll, streamApi, finishModel, apiAvailable, adminSettings, finopsTabEndpoint, parSource, folderSource, mergeSources, loadFindingChecks, loadFindingEvidence, loadSuppressedFindings, loadOverviewSnapshot, canLoadFindingByKey, loadFindingByKey, supportsFindingSearch } from "./data.js";
import FinOps from "./FinOps.jsx";
import ActivityEvidence from "./ActivityEvidence.jsx";
import ActivityTimeline from "./ActivityTimeline.jsx";
import ChangeValue from "./ChangeValue.jsx";
import TimelineBrowser, { TimelinePicker } from "./TimelineBrowser.jsx";
import { foldActivity, foldChanges, loadExactResource, loadResourceHistoryPage, loadTimelineWindow, supportsIndexedHistory } from "./data.js";
import ResourceOcid, { OcidText, shortOcid } from "./ResourceOcid.jsx";
import Admin, { adminApi } from "./Admin.jsx";
import Fleet from "./Fleet.jsx";
import "./fleet.css";
import { sampleModel } from "./sample.js";
import ActionButton, { Pending } from "./ActionButton.jsx";
import { ResourceTracker } from "./Operations.jsx";
import { AuditReportStatus, useAuditReportJob } from "./AuditReport.jsx";
import { categoryKey, categoryOptions, hasCategory, labelsFor, parseCategories } from "./categories.js";
import { activityCategoryLabel, activityFeed, activityFields, categorizeActivity, currentIgnoredFields, exactPath, firstSeenByScan } from "./activity.js";
import nistCatalog from "../../function/guard/nist_rules/catalog.json";
import oracleLogo from "./oracle-symbol.png";

const Badge = ({ v }) => <span className={`badge ${v}`}>{v?.replaceAll("_", " ")}</span>;
const GOOD = ["RUNNING", "AVAILABLE", "ACTIVE", "ENABLED"], WARN = ["STOPPED", "STOPPING", "INACTIVE", "DISABLED", "FAILED", "TERMINATING"];
const StateChip = ({ s }) => (s ? <span className={"state " + (GOOD.includes(s) ? "good" : WARN.includes(s) ? "warn" : "")} title="State of the resource at the last scan">{s}</span> : null);
const short = (s, n = 38) => (s && s.length > n ? s.slice(0, n - 1) + "…" : s || "");
const fmt = (t) => (t ? new Date(t).toLocaleString() : "");
const fmtS = (t) => (t ? new Date(t).toLocaleString(undefined, { year: "2-digit", month: "numeric", day: "numeric", hour: "numeric", minute: "2-digit" }) : "");
const compLabel = (p) => (!p || p === "/" ? "root" : p);
const sevName = (n) => Object.keys(SEV).find((k) => SEV[k] === n);

function localInputTime(ms) {
  const time = new Date(ms);
  return new Date(ms - time.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
}

// ------------------------------------------------------------------ the table
// Every column fits the page (fixed layout, ellipsis, full text on hover) and has its own filter box under the
// header that narrows the rows as you type. The single search box at the top searches all fields of every row.
// cols: { key, label, w (% width), get(row) -> text used for filtering/sorting, sort?(row) -> sort key, render?(row) }
const PAGE_SIZE = HISTORY_PAGE_SIZE;

function readFindingsPreference(key) {
  try { return JSON.parse(sessionStorage.getItem(`compass.findings.${key}`)) || {}; }
  catch { return {}; }
}

function saveFindingsPreference(key, value) {
  try { sessionStorage.setItem(`compass.findings.${key}`, JSON.stringify(value)); }
  catch { /* Findings still works when browser storage is unavailable. */ }
}

const FINDING_STATUS_OPTIONS = [["OPEN","Active"],["SUPPRESSED","Suppressed"],["RESOLVED","Resolved"],["DISABLED","Disabled"]];

function DataTable({ resourceSearch = false, rows, cols, q, rowText, onRow, defaultSort, empty = "Nothing matches.", loading = false, scope, more, onMore, historyButtons, findingsPaging = false, findingStatus, scoped = false, historyError = false, exportName, exportHistory, extraFilters = [], savedView, onFilters, onBulk }) {
  const [saved] = useState(() => findingsPaging ? readFindingsPreference("table") : {});
  const [filters, setFilters] = useState(() => Object.fromEntries(
    Object.entries(saved.filters || {}).filter(([key]) => cols.some(col => col.key === key && col.filterable !== false))
  ));
  const [sort, setSort] = useState(saved.sort || defaultSort || { key: cols[0].key, dir: 1 });
  const [page, setPage] = useState(1);
  useEffect(() => {
    if (findingsPaging) saveFindingsPreference("table", { filters, sort });
    onFilters?.(filters);
  }, [filters, sort, findingsPaging, onFilters]);
  const prepared = useMemo(() => rows.map((r) => {
    const vals = cols.map((c) => String(c.get(r) ?? ""));
    return { r, vals: vals.map((v) => v.toLowerCase()), hay: (vals.join(" ") + " " + (rowText ? rowText(r) : "")).toLowerCase() };
  }), [rows, cols, rowText]);
  const terms = q.toLowerCase().split(/\s+/).filter(Boolean);
  const active = cols.map((c, i) => [i, (filters[c.key] || "").toLowerCase().trim()]).filter(([, f]) => f);
  const shown = useMemo(() => {
    const isRuleId = value => findingsPaging && /^(?:cis|nist|tag|cus|gov|net|sto|pa|ad|obp)-(?:[a-z]+-)?[0-9]+(?:[.-][a-z0-9]+)*$/i.test(value);
    const out = prepared.filter(p => {
      const rule = String(p.r.rule_id || "").toLowerCase();
      return terms.every(t => isRuleId(t) ? rule === t : p.hay.includes(t)) &&
        active.every(([i, f]) => cols[i].key === "rule" && isRuleId(f) ? rule === f : p.vals[i].includes(f));
    });
    const c = cols.find((x) => x.key === sort.key);
    if (c) {
      const k = (p) => (c.sort ? c.sort(p.r) : String(c.get(p.r) ?? "").toLowerCase());
      out.sort((a, b) => { const x = k(a), y = k(b); return (x > y ? 1 : x < y ? -1 : 0) * sort.dir; });
    }
    return out;
  }, [prepared, q, filters, sort]);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState("");
  useEffect(() => {
    if (!exporting || loading || exportHistory?.loading) return;
    if (historyError || exportHistory?.error) {
      setExporting(false);
      setExportError("Could not load the full report. Refresh and try again.");
      return;
    }
    if (exportHistory?.loadMore) {
      exportHistory.loadMore();
      return;
    }
    if (more) {
      onMore(Number.MAX_SAFE_INTEGER);
      return;
    }
    setExporting(false);
    const fields = findingsPaging ? [...cols, {label: "Resource ID", get: r => r.resource_id},
      {label: "Message", get: r => r.message}] : cols;
    const data = [fields.map(c => ({value: c.label, fontWeight: "bold"})),
      ...shown.map(({r}) => fields.map(c => {
        const value = c.get(r) ?? "";
        return {type: typeof value === "number" ? Number : String, value};
      }))];
    writeXlsxFile(data, {sheet: exportName, fileName: "Compass-" + exportName + ".xlsx"})
      .catch(error => setExportError(error.message));
  }, [exporting, loading, more, historyError, shown, onMore, cols, findingsPaging, exportName, exportHistory]);
  const searching = !historyError && (loading || (more && (!findingsPaging || shown.length < PAGE_SIZE))) &&
    (scoped || terms.length > 0 || active.length > 0);
  useEffect(() => {
    if (!searching || loading || !more || !onMore) return;
    const timer = setTimeout(() => onMore(findingsPaging ? PAGE_SIZE : FINDINGS_INITIAL_LIMIT), 250);
    return () => clearTimeout(timer);
  }, [searching, loading, more, onMore, findingsPaging, q, filters, scope]);
  const navigation = useRef(0);
  useEffect(() => {
    navigation.current++;
    setPage(1);
  }, [q, filters, sort, scope]);
  const pageCount = Math.max(1, Math.ceil(shown.length / PAGE_SIZE));
  const visiblePage = Math.min(page, pageCount);
  const start = (visiblePage - 1) * PAGE_SIZE;
  const chips = [...extraFilters, ...active.map(([i]) => ({
    label: cols[i].label, value: filters[cols[i].key],
    clear: () => setFilters(previous => ({...previous, [cols[i].key]: ""}))
  }))];
  const [bulk, setBulk] = useState(null), [reason,setReason] = useState(""), [bulkExpiry,setBulkExpiry] = useState("");
  const signature=JSON.stringify([q,filters,scope,extraFilters.map(f=>[f.label,f.value])]);
  const eligible = chips.some(f => f.label !== "View" && String(f.value ?? "").trim());
  const selection = useRef(null);
  selection.current = {signature, eligible, loading, historyError, keys: bulk && onBulk ? new Set(shown.map(p => p.r.key)) : null};
  useEffect(() => () => { selection.current = null; }, []);
  useEffect(()=>{
    if (!bulk || bulk.running) return;
    if (!eligible || bulk.signature !== signature) {setBulk(null); return;}
    if (bulk.rows) return;
    if (historyError || signature!==bulk.signature) {setBulk(null); return;}
    if (loading) return;
    if (more) {onMore(Number.MAX_SAFE_INTEGER); return;}
    const matches = new Map();
    for (const {r} of shown) {
      if (r.key && r.rule_id && (r.status === "OPEN" || r.status === "NEW")) matches.set(r.key, r);
    }
    setBulk({...bulk, rows:Array.from(matches.values())});
  },[bulk,loading,more,shown,signature,historyError,onMore]);
  async function applyBulk() {
    if (!bulk?.rows?.length || bulk.running) return;
    let pending=bulk.rows;
    setBulk({...bulk,running:true});
    try {
      while(pending.length) {
        const live = selection.current;
        if (!live?.eligible || live.signature !== bulk.signature || live.loading || live.historyError ||
            pending.slice(0,100).some(row => !live.keys.has(row.key))) {
          throw new Error("The filtered results changed. Cancel and review the current matches.");
        }
        const rows=pending.slice(0,100).map(({key,rule_id,resource_id,resource_name})=>({key,rule_id,resource_id,resource_name}));
        const data=await adminApi("POST",bulk.action==="suppress" ? "bulk-suppress" : "bulk-finding-status",{rows,reason,filters:chips.map(({label,value})=>({label,value:String(value)})),action:bulk.action,...(bulk.action==="suppress" ? {expires_on:bulkExpiry} : {})});
        onBulk(data.items); pending=pending.slice(rows.length);
      }
      setBulk(null); setReason("");
    } catch(e){setBulk({...bulk,rows:pending,running:false,error:e.message});}
  }
  const lastPartialPage = visiblePage === pageCount && shown.length < start + PAGE_SIZE;
  const next = async () => {
    const request = ++navigation.current;
    if (visiblePage === pageCount && more) {
      const ok = await onMore();
      if (ok === false || request !== navigation.current) return;
    }
    if (!lastPartialPage || visiblePage < pageCount) setPage(visiblePage + 1);
  };
  return (
    <div className="card" style={{ padding: 0 }}>
      {savedView && <SavedFilters key={savedView.key} storageKey={savedView.key}
        capture={()=>({...savedView.values, columns:filters, sort})} shareFindings={findingsPaging} shared={savedView.shared} apply={v=>{setFilters(v.columns||{}); if(v.sort)setSort(v.sort);setPage(1);savedView.apply(v);}} />}
      {(chips.length > 0 || exportName || historyButtons || savedView) && <div className="table-actions">
        {chips.length > 0 && <div className="active-filters" aria-label="Active filters">
          {chips.map(({label, value, clear}, i) => <button className="chip" key={i}
            title={`${label}: ${value}`} aria-label={`Clear ${label} filter ${value}`} onClick={clear}>{label}: <b>{value}</b> ×</button>)}
          <button className="btn ghost" onClick={() => { setFilters({}); extraFilters.forEach(f => f.clear()); }}>Clear filters</button>
        </div>}
      {onBulk && eligible && ["suppress","resolve"].map(action=><button className="btn ghost" key={action} disabled={!!bulk || historyError || loading} onClick={()=>{setReason("");setBulkExpiry("");setBulk({action,signature});}}>{action==="suppress"?"Suppress":"Resolve"} matching findings</button>)}
      {findingsPaging && savedView && <CopySearchLink capture={()=>({...savedView.values,columns:filters,sort})}/>}
      {exportName && <button className="btn excel-download" disabled={loading || exporting || historyError}
        onClick={() => { setExportError(""); setExporting(true); }}>
        {exporting ? "Preparing Excel report..." : "Download Excel"}
      </button>}</div>}
      {bulk && <div className="card" role="group" aria-label="Review matching findings">
        {!bulk.rows ? <Pending>Loading all matching findings…</Pending> : <>
          <strong>{bulk.action==="suppress"?"Suppress":"Resolve"} {bulk.rows.length} matching open findings?</strong>
          <div>{chips.map(f => f.label + ": " + f.value).join(" · ")}</div>
          <details><summary>Matching findings by rule</summary><ul>{Object.entries(bulk.rows.reduce((counts,r) => {
            counts[r.rule_id] = (counts[r.rule_id] || 0) + 1; return counts;
          }, {})).map(([rule,count]) => <li key={rule}>{rule} · {count}</li>)}</ul></details>
          <label> Comment <input maxLength={500} value={reason} disabled={bulk.running} onChange={e=>setReason(e.target.value)}/></label>
          {bulk.action==="suppress" && <label>Reopen on (optional, UTC) <input type="date" disabled={bulk.running} value={bulkExpiry} onChange={e=>setBulkExpiry(e.target.value)}/></label>}
          <button className="btn" disabled={bulk.running || !bulk.rows.length || reason.trim().length<3 || bulk.signature!==signature} onClick={applyBulk}>{bulk.running?"Saving…":"Confirm"}</button>
          {bulk.error && <p role="alert">{bulk.error} {bulk.rows.length} remaining.</p>}
        </>}<button className="btn ghost" disabled={bulk.running} onClick={()=>setBulk(null)}>Cancel</button></div>}
      {exportError && <div role="alert">{exportError}</div>}
      
      <div className="table-result-space" style={{minHeight: (findingsPaging || exportName || savedView) ? "min(56vh, 34rem)" : undefined}}><ResizableTable layout={[exportName || "data", ...cols.map(c => c.key)].join(".")} className="dt">
        <colgroup>{cols.map((c) => <col key={c.key} style={{ width: c.w + "%" }} />)}</colgroup>
        <thead>
          <tr>{cols.map((c) => (
            <th key={c.key} scope="col" aria-sort={sort.key === c.key ? (sort.dir > 0 ? "ascending" : "descending") : undefined}>
              <button type="button" className="table-sort" onClick={() => setSort({ key: c.key, dir: sort.key === c.key ? -sort.dir : 1 })}>{c.label}<span aria-hidden="true">{sort.key === c.key ? (sort.dir > 0 ? " ▲" : " ▼") : ""}</span></button>
            </th>))}</tr>
          <tr className="fr">{cols.map((c) => (
            <th key={c.key}>{c.key === "status" && findingStatus
              ? <select aria-label="Filter findings by status" value={findingStatus.value}
                  onChange={e => findingStatus.onChange(e.target.value)}>
                  {FINDING_STATUS_OPTIONS.map(([value,label])=><option key={value} value={value}>{label}</option>)}
                </select>
              : c.filterable !== false && <input aria-label={`Filter by ${c.label}`} value={filters[c.key] || ""} placeholder="filter"
                  onChange={(e) => setFilters({ ...filters, [c.key]: e.target.value })} />}</th>))}</tr>
        </thead>
        <tbody>
          {shown.slice(start, start + PAGE_SIZE).map((p, k) => (
            <tr key={p.r.key || p.r.id || k} tabIndex={onRow ? 0 : undefined} onClick={() => onRow?.(p.r)}
              onKeyDown={e => { if (onRow && e.target === e.currentTarget && ["Enter", " "].includes(e.key)) { e.preventDefault(); onRow(p.r); } }}>{cols.map((c, i) => <td key={c.key} title={String(c.get(p.r) ?? "")}>{c.render ? c.render(p.r) : <OcidText value={String(c.get(p.r) ?? "")} />}</td>)}</tr>))}
          {!shown.length && <tr><td colSpan={cols.length} className="mute">{findingsPaging && !historyError && (loading || searching) ? <Pending key={scope}>Searching findings…</Pending> : resourceSearch && searching ? "Searching resources…" : searching ? "Matches will appear here as history is searched." : loading && !historyError ? "More history is loading…" : more ? "No matches in the loaded pages." : empty}</td></tr>}
        </tbody>
      </ResizableTable></div>
      <div className="foot">
        <span role="status" className="table-search-status">{findingsPaging && (loading || searching) && !historyError ? (shown.length > 0 && <Pending key={scope} announce={false}>Loading findings…</Pending>) : resourceSearch && (searching || loading) && !historyError ? <Pending key={JSON.stringify([scope,q,filters])} announce={false}>{searching ? "Searching resources…" : "Loading resources…"}</Pending> : searching ? "Searching history…" : loading && !historyError ? "Loading records…" : ""}</span>
        {!findingsPaging && !loading && !more && !historyError && <span>{shown.length ? `${start + 1}–${Math.min(start + PAGE_SIZE, shown.length)} of ${shown.length.toLocaleString()}` : "0 rows"}</span>}
        {(findingsPaging || pageCount > 1 || more || historyButtons) && <div className="table-pagination" role="group" aria-label={findingsPaging ? "Findings pages" : "Table pages"}>
          {findingsPaging && <button className="btn ghost" disabled={visiblePage === 1} onClick={() => { navigation.current++; setPage(1); }}>First page</button>}
          <button className="btn ghost" disabled={visiblePage === 1} onClick={() => { navigation.current++; setPage(visiblePage - 1); }}>{findingsPaging ? "Previous page" : "Previous"}</button>
          <span aria-live="polite">Page {visiblePage}{!findingsPaging && !loading && !more && !historyError && ` of ${pageCount}`}</span>
          <ActionButton className="btn ghost" disabled={visiblePage === pageCount && (!more || loading)} working="Loading…" onClick={next}>
            {findingsPaging && historyError && more && visiblePage === pageCount ? "Retry page" : !findingsPaging && more && lastPartialPage ? "Load older findings" : "Next"}
          </ActionButton>
          {historyButtons}
        </div>}
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ drawers
function useDismissOutside(ref, dismiss) {
  useEffect(() => {
    if (!dismiss) return undefined;
    const outside = (event) => { if (ref.current && !ref.current.contains(event.target)) dismiss(); };
    const escape = (event) => { if (event.key === "Escape") dismiss(); };
    document.addEventListener("pointerdown", outside);
    document.addEventListener("keydown", escape);
    return () => {
      document.removeEventListener("pointerdown", outside);
      document.removeEventListener("keydown", escape);
    };
  }, [ref, dismiss]);
}

function Drawer({ onClose, children, dismissOutside = false, wide = false }) {
  const panel = useRef(null);
  useDismissOutside(panel, dismissOutside ? onClose : null);
  return (<div className={`drawer${wide ? " drawer-wide" : ""}`} ref={panel}><button className="btn ghost close" onClick={onClose}>Close ✕</button>{children}</div>);
}
function DiffTable({ diff, ignored }) {
  if (!diff?.length) return <div className="mute">No field-level values were recorded for this change.</div>;
  return (
    <div className="diff-scroll" tabIndex={0} role="region" aria-label="Field differences">
      <ResizableTable layout="resource-diff" className="diff">
        <colgroup><col className="diff-field-column" /><col /><col /></colgroup>
        <thead><tr><th scope="col">Field</th><th scope="col">Previous</th><th scope="col">New</th></tr></thead>
        <tbody>
          {diff.map((d, i) => {
            const suppressed = ignored?.has(exactPath(d.path));
            return <tr key={i} className={suppressed ? "ignored-field" : undefined}>
              <td className="diff-field"><code>{d.path}</code>{suppressed && <IgnoredFieldLabel />}</td>
              {d.values_hidden ? <td colSpan={2} className="mute">Values hidden</td> : <>
                <td className="del"><ChangeValue value={d.before} side="before" operation={d.op} /></td>
                <td className="add"><ChangeValue value={d.after} side="after" operation={d.op} /></td>
              </>}
            </tr>;
          })}
        </tbody>
      </ResizableTable>
    </div>
  );
}
const IgnoredFieldLabel = () => <span className="ignored-field-label">Suppressed</span>;
function ChangeValues({ change, ignored }) {
  if (ignored && change.diff?.some(({ path }) => ignored.has(exactPath(path)))) {
    return <DiffTable diff={change.diff} ignored={ignored} />;
  }
  if (["iam_user", "iam_group"].includes(change.resource?.resource_type)) {
    return <IdentityScanChanges change={change} />;
  }
  if (change.resource?.resource_type !== "iam_policy") return <DiffTable diff={change.diff} />;
  const statements = change.policy_statements;
  const fields = (change.diff || []).filter((field) => !/^statements(?:\[|$)/.test(field.path));
  const edits = (change.diff || []).filter((field) => /^statements(?:\[|$)/.test(field.path));
  const values = (value) => Array.isArray(value) ? value : typeof value === "string" ? [value] : [];
  const before = new Set(edits.filter((field) => field.op !== "added").flatMap((field) => values(field.before)));
  const after = new Set(edits.filter((field) => field.op !== "removed").flatMap((field) => values(field.after)));
  const groups = Array.isArray(statements) ? [[change.operation === "DELETED" ? "Statements before deletion" : "Statements at creation", statements, ""]] : [
    ["Added statements", [...after].filter((value) => !before.has(value)), "added"],
    ["Removed statements", [...before].filter((value) => !after.has(value)), "removed"],
  ].filter(([, list]) => list.length);
  return <div className="policy-history">
    {groups.map(([title, list, tone]) => <section className={tone} key={title}><h3>{title}</h3>
      {list.length ? <ul>{list.map((value, i) => <li key={i}><code><OcidText value={value} /></code></li>)}</ul> : <p>No statements recorded.</p>}
    </section>)}
    {!groups.length && <p className="mute">{fields.length ? "No statement changes were recorded." : "No statement values were captured for this entry."}</p>}
    {fields.length > 0 && <details><summary>Other changed fields ({fields.length})</summary><DiffTable diff={fields} /></details>}
  </div>;
}

const identityFieldNames = { display_name: "Display name", description: "Description", lifecycle_state: "Account state",
  member_count: "Number of members", is_tenancy_admin: "Tenancy administrator", is_admin_group: "Administrators group",
  "member_names[]": "Group members", "group_names[]": "Group membership" };
function IdentityDetails({ fields = [], groups = [], ignored }) {
  return <div className="identity-details">
    {groups.filter(([, values]) => values?.length).map(([label, values]) =>
      <div key={label} className={ignored?.has("members") ? "ignored-field" : undefined}><b>{label}{ignored?.has("members") && <IgnoredFieldLabel />}</b><ul>{values.map((value, i) => <li key={i} title={value}>{value.startsWith("ocid1.") ? <ResourceOcid id={value} short /> : <OcidText value={value} />}</li>)}</ul></div>)}
    {fields.map(({ path, name, before, after, op, values_hidden }, i) => <div className={"identity-field" + (ignored?.has(exactPath(path)) ? " ignored-field" : "")} key={i}><b>{name}{path && <small> · {path}</small>}{ignored?.has(exactPath(path)) && <IgnoredFieldLabel />}</b>
      {values_hidden ? <span className="change-values-hidden">Values hidden</span> : <>
      <div><small>Previous</small> <ChangeValue value={before} side="before" operation={op} booleanLabels /></div><div><small>New</small> <ChangeValue value={after} side="after" operation={op} booleanLabels /></div></>}</div>)}
  </div>;
}

function IdentityScanChanges({ change }) {
  const diff = change.diff || [];
  const membership = diff.filter((d) => /^(member_names|group_names)\[\]$/.test(d.path));
  const fields = diff.filter((d) => !membership.includes(d)).map((d) => ({
    name: identityFieldNames[d.path] || d.path.replace(/_/g, " "),
    before: d.before, after: d.after, op: d.op, values_hidden: d.values_hidden,
  }));
  const groups = [
    ["Added", membership.filter((d) => !d.values_hidden && d.op === "added" && typeof d.after === "string").map((d) => d.after)],
    ["Removed", membership.filter((d) => !d.values_hidden && d.op === "removed" && typeof d.before === "string").map((d) => d.before)],
  ];
  return diff.length ? <IdentityDetails fields={fields} groups={groups} /> : <p className="mute">No field values were recorded for this change.</p>;
}

function identitySummary(activity) {
  const details = activity.identity || {};
  const ignored = new Set(activity.ignoredMatches || []);
  if (details.address_changed && details.target && !ignored.has("addresses")) return `Postal address updated for ${details.target}.`;
  if (details.member && details.target) {
    if (activity.label === "User added to group") return `${details.member} was added to ${details.target}.`;
    if (activity.label === "User removed from group") return `${details.member} was removed from ${details.target}.`;
  }
  const fields = (activity.audit_diff || []).filter(({ path }) => !ignored.has(exactPath(path)));
  const first = fields[0];
  if (first) {
    const others = new Set(fields.map((row) => row.path)).size - 1;
    const operation = fields.some((row) => row.path === first.path && row.op !== first.op) ? "changed" : first.op;
    return `${first.path} ${operation}${others ? ` and ${others} more` : ""}`;
  }
  const known = (details.fields || []).filter(({ path }) => !ignored.has(exactPath(path)));
  if (known.length) return `${known[0].name} changed${known.length > 1 ? ` and ${known.length - 1} more` : ""}`;
  return "";
}

function hasIdentityEvidence(activity) {
  const details = activity.identity || {};
  return !!(identitySummary(activity) || details.fields?.length || details.members_added?.length ||
    details.members_removed?.length || details.members_recorded?.length || activity.hidden_fields);
}

function CategoryBadges({ item }) {
  const labels = labelsFor(item);
  return labels.length ? <span className="category-chips">
    {labels.map((category) => <span className="category-chip" key={categoryKey(category)}>{category}</span>)}
  </span> : null;
}

function Actor({ c }) {
  if (!c.actor) return <span className="mute">not recorded (found by a scan, no audit entry matched)</span>;
  return <span><OcidText value={c.actor.principal_name || c.actor.principal_id || c.actor.display_label} />{c.actor.context && <span> ({c.actor.context})</span>}{c.actor.ip_address ? <span className="mute"> · {c.actor.ip_address}</span> : null}</span>;
}
function ChangeItem({ c, withResource }) {
  const firstSeen = firstSeenByScan(c);
  return (
    <div className="it">
      {firstSeen ? <span className="badge DISCOVERED">First seen by scan</span> : <Badge v={c.operation} />} <b>{fmt(c.changed_at)}</b>
      {(!firstSeen || c.actor) && <> <span className="mute">by</span> <Actor c={c} /></>}
      {firstSeen && <div className="hint">
        {c.resource_created_at ? <>Created in OCI at <b>{fmt(c.resource_created_at)}</b>. </> : null}
        No OCI Audit creation event was matched.
      </div>}
      {withResource && <div>{c.resource.name} <span className="mute">({c.resource.resource_type}) · {compLabel(c.resource.compartment_path)}</span></div>}
      <div style={{ marginTop: 6 }}><ChangeValues change={c} /></div>
      {c.audit_events?.length > 0 && <div className="hint">Audit: {c.audit_events.map((e) => e.event_name).filter(Boolean).join(", ")}</div>}
    </div>
  );
}
const SCAN_STATUS_COLOR = { OPEN: "#d92d20", RESOLVED: "#2b7a4b", ERROR: "#b42318", NOT_FOUND: "#825318", NOT_CHECKED: "#667085" };
function SegmentBar({ f }) {
  const t0 = new Date(f.segments[0].from).getTime(), t1 = Math.max(new Date(f.segments.at(-1).to).getTime(), t0 + 1);
  return (<div className="bar">{f.segments.map((s, i) => {
    const a = new Date(s.from).getTime(), b = i === f.segments.length - 1 ? t1 : new Date(f.segments[i + 1].from).getTime();
    return <i key={i} title={`${s.status === "NOT_FOUND" ? "Inaccessible" : s.status.replaceAll("_", " ")} ${fmt(s.from)}`} style={{ flex: Math.max(b - a, 1), background: SCAN_STATUS_COLOR[s.status] || "#667085" }} />;
  })}</div>);
}
// A status an admin just set on this screen, shown before the page is reloaded (the server applies the same rule).
function manual(r, it) {
  const hist = it?.history || [];
  const next = { ...r, manual_history: hist };
  // A scan can resolve a finding independently of its saved exception.
  if (r.status === "RESOLVED" && !r.resolution || r.status === "DISABLED") return next;
  const open = r.scanStatus || (r.suppression || r.resolution ? "OPEN" : r.status);
  const expired = it?.expires_on && it.expires_on <= new Date().toISOString().slice(0, 10);
  if (!it || it.state === "CLEARED" || expired) return { ...next, status: open, suppression: undefined, resolution: undefined };
  if (it.state === "RESOLVED") {
    if ((r.lastSeen || "").slice(0, 19) > (it.at || "").slice(0, 19)) return { ...next, status: open, suppression: undefined, resolution: undefined };
    return { ...next, status: "RESOLVED", resolution: it, suppression: undefined };
  }
  return { ...next, status: "SUPPRESSED", scanStatus: open, suppression: it, resolution: undefined };
}
function FindingStatusBox({ f, onChanged, initialAction }) {
  const [ask, setAsk] = useState(initialAction), [why, setWhy] = useState(""), [busy, setBusy] = useState(false), [err, setErr] = useState("");
  const [expiry, setExpiry] = useState("");
  const earliestReopen = new Date(Date.now() + 86400000).toISOString().slice(0, 10);
  const invalidExpiry = !!expiry && expiry < earliestReopen;
  if (!adminSettings()?.enabled || !["OPEN", "NEW", "SUPPRESSED", "RESOLVED"].includes(f.status)) return null;
  if (f.status === "RESOLVED" && !f.resolution) return null;                // fixed by a scan, nothing to change by hand
  const go = async (route) => {
    setBusy(true); setErr("");
    try {
      const reason = why.trim();
      const r = await adminApi("POST", route, { key: f.key, rule_id: f.rule_id, resource_id: f.resource_id, resource_name: f.resource_name,
        reason, ...(route === "suppress" ? { expires_on: expiry } : {}) });
      onChanged(f.key, r.items[f.key] || null); setAsk(null); setWhy(""); setExpiry("");
    } catch (e) { setErr(e.message); } finally { setBusy(false); }
  };
  const who = (x) => `${x?.by || "an admin"}${x?.at ? ` on ${new Date(x.at).toLocaleDateString()}` : ""}`;
  if (f.status === "SUPPRESSED") return (
    <div className="explain" style={{ marginTop: 10 }}>
      <b>Suppressed</b> by {who(f.suppression)}: <i>{f.suppression?.reason}</i>
      <div className="mute">It is still scanned and recorded, but it is not counted as open and does not send notifications.</div>
      {f.suppression?.expires_on && <div className="exception-date">Reopens on <time dateTime={f.suppression.expires_on}>{f.suppression.expires_on}</time> (UTC)</div>}
      {err && <div className="err">{err}</div>}
      <div className="row" style={{ marginTop: 8 }}><ActionButton className="btn ghost" working="Removing suppression…" onClick={() => go("unsuppress")}>Remove suppression</ActionButton></div>
      {ask === "expiry" ? <div className="feature-action">
        <label>Comment <input maxLength={500} value={why} onChange={e=>setWhy(e.target.value)}/></label>
        <label>Reopen on (UTC) <input type="date" min={earliestReopen} value={expiry} onChange={(e) => setExpiry(e.target.value)} /></label>
        {invalidExpiry && <p className="err" role="alert">Choose a date after today (UTC).</p>}
        <ActionButton className="btn ghost" working="Saving date…" disabled={busy || invalidExpiry || why.trim().length < 3} onClick={() => go("suppress")}>Save suppression</ActionButton>
        <button type="button" className="btn ghost" disabled={busy} onClick={() => setAsk(null)}>Cancel</button>
      </div> : <button type="button" className="btn ghost" onClick={() => { setWhy(f.suppression?.reason || ""); setExpiry(f.suppression?.expires_on || ""); setAsk("expiry"); }}>Edit comment and date</button>}
    </div>);
  if (f.status === "RESOLVED") return (
    <div className="explain" style={{ marginTop: 10 }}>
      <b>Marked resolved</b> by {who(f.resolution)}: <i>{f.resolution?.reason}</i>
      <div className="mute">If a later scan finds the issue again, it opens again by itself.</div>
      {err && <div className="err">{err}</div>}
      <div className="row" style={{ marginTop: 8 }}><ActionButton className="btn ghost" working="Reopening…" onClick={() => go("reopen")}>Reopen now</ActionButton></div>
    </div>);
  return (
    <div style={{ marginTop: 10 }}>
      {!ask ? <div className="row" style={{ gap: 8 }}><button className="btn ghost" onClick={() => setAsk("resolve")}>Mark resolved</button><button className="btn ghost" onClick={() => setAsk("suppress")}>Suppress</button></div> : <div className="explain">
        <div><b>{ask === "resolve" ? "What was done to resolve it?" : "Suppression comment"}</b> <span className="mute">Required. Saved with your name in the admin activity.</span></div>
        <div className="mute">{ask === "resolve" ? "It shows as resolved. If the next scan still finds the issue, it opens again." : "Notifications resume on the reopening date or when someone removes the suppression."}</div>
        <input autoFocus maxLength={500} style={{ width: "100%", marginTop: 6 }} value={why} onChange={(e) => setWhy(e.target.value)} placeholder={ask === "resolve" ? "For example: added the missing tags, ticket OPS-42" : "For example: approved exception, ticket SEC-123"} />
        {ask === "suppress" && <label className="exception-date">Reopen on (optional, UTC) <input type="date" min={earliestReopen} value={expiry} onChange={(e) => setExpiry(e.target.value)} /></label>}
        {ask === "suppress" && invalidExpiry && <p className="err" role="alert">Choose a date after today (UTC).</p>}
        {err && <div className="err">{err}</div>}
        <div className="row" style={{ marginTop: 8 }}><ActionButton className="btn" working="Saving…" disabled={why.trim().length < 3 || (ask === "suppress" && invalidExpiry)} onClick={() => go(ask)}>{ask === "resolve" ? "Mark resolved" : "Suppress this finding"}</ActionButton><button className="btn ghost" disabled={busy} onClick={() => { setAsk(null); setErr(""); setExpiry(""); }}>Cancel</button></div>
      </div>}
    </div>);
}
const SCAN_RESULTS = {
  scan_error: "The scan hit an error and could not verify this finding.",
  verification_unavailable: "This check reported no matching finding, but did not confirm that it checked this resource.",
  no_matching_violation: "The scan ran the rule and found no matching violation.",
  resource_not_collected: "The scan did not return the resource. There is no configuration snapshot for this scan.",
  outside_rule_scope: "The resource was outside the rule’s scope. The scan did not evaluate it against this rule.",
  outside_scan_plan: "The resource was in scope, but its compartment was not included in this scan’s plan.",
  finding_detected: "Configuration captured when this scan detected the issue.",
  saved_observation: "The full configuration snapshot is unavailable. These are the observations retained for this exact scan.",
};

function ParEvidence({ details }) {
  const access = details.access_type;
  if (!access) return null;
  const multi = access.startsWith("AnyObject");
  const scope = details.scope || (multi ? (details.object_name ? "prefix" : "whole bucket") : "single object");
  const expiry = details.expires_at ? fmt(details.expires_at) : details.expires_in_days === 0
    ? "Less than 24 hours remained at the scan" : details.expires_in_days != null
      ? `${details.expires_in_days} full days remained at the scan` : "Unknown";
  return <div><p><b>Access at this scan</b> · {access} · {scope}{details.object_name && <> · {details.object_name}</>}</p>
    <p><b>Expiry</b> · {expiry}</p>
    {details.matched_conditions?.length > 0 && <p><b>{details.evaluation_basis ? "Triggered by" : "Triggered at this earlier scan"}</b> · {details.matched_conditions.join(", ")}</p>}
    {!details.evaluation_basis && <p>The earlier rule also checked write access and bucket scope. The current rule flags only PARs whose remaining lifetime exceeds the configured limit.</p>}
  </div>;
}

function ScanEvidence({ findingKey, scan }) {
  const [state, setState] = useState(null);
  if (!scan.source && !scan.observation) return <div className="mute">This scan has no saved configuration reference.</div>;
  const load = async () => {
    setState({ loading: true });
    try {
      const evidence = scan.source ? await loadFindingEvidence(findingKey, scan) : null;
      setState({ evidence: evidence || (scan.observation && { ...scan.observation, result: "saved_observation" }) });
    }
    catch (error) { setState({ error: error.message }); }
  };
  const config = state?.evidence?.configuration;
  return <details className="scan-evidence" onToggle={(event) => { if (event.currentTarget.open && !state) load(); }}>
    <summary>{scan.status === "OPEN" || scan.status === "RESOLVED" ? "View configuration at this scan" : "View scan details"}</summary>
    {state?.loading && <Pending>Loading snapshot…</Pending>}
    {state?.error && <div className="err" role="alert">Could not load the saved scan evidence. {state.error} <ActionButton className="btn ghost" onClick={load} working="Loading evidence…">Retry evidence</ActionButton></div>}
    {state && !state.loading && !state.error && <>
      <p>{SCAN_RESULTS[state.evidence?.result] || "Configuration snapshot unavailable for this scan."}</p>
      {state.evidence?.message && <p className="mono">{state.evidence.message}</p>}
      {state.evidence?.oversized && <p>The snapshot exceeds the size limit for this view.</p>}
      {state.evidence?.observed && Object.keys(state.evidence.observed).length > 0 && <><b>Values checked in this scan</b><pre><OcidText value={JSON.stringify(state.evidence.observed, null, 2)} /></pre></>}
      {findingKey.startsWith("NIST-SI-7.1|") && scan.status === "OPEN" && !Object.hasOwn(state.evidence?.observed || {}, "image_policy_config") && <p>This scan flagged image verification because the policy was absent or its enabled flag was not true. The scan did not retain which value it read.</p>}
      {findingKey.startsWith("NIST-AC-3.1|") && state.evidence?.observed && <ParEvidence details={state.evidence.observed} />}
      {config?._truncated && <p className="mute">This scan saved a shortened configuration snapshot.</p>}
      {config?.is_public !== undefined && <p><b>Public access</b> · {config.is_public ? "Enabled" : "Disabled"}{config.public_access_type && ` (${config.public_access_type})`}</p>}
      {config && <pre><OcidText value={JSON.stringify(config, null, 2)} /></pre>}
    </>}
  </details>;
}

const SCAN_STATUS_TEXT = {
  RESOLVED: "The scan found no violation.",
  ERROR: "The scan could not verify this finding.",
  NOT_FOUND: "Inaccessible. The resource was missing from the scan. See the dead letter queue in Health & Operations.",
  NOT_CHECKED: "The scan did not confirm that this resource was checked.",
};

const CHECK_TIME_LABEL = { checked: "Checked at", run_started: "Scan run time", recorded: "Recorded at" };

function FindingScanTimeline({ findingKey }) {
  const [page, setPage] = useState(null);
  const [error, setError] = useState("");
  const load = useCallback(async (before = "") => {
    setError("");
    try {
      const result = await loadFindingChecks(findingKey, before);
      setPage((previous) => ({ checks: before ? [...previous.checks, ...result.checks] : result.checks, next: result.next }));
    } catch (e) { setError(e.message); }
  }, [findingKey]);
  useEffect(() => { load(); }, [load]);

  return <>
    <div className="sec">Scan timeline</div>
    {!page && !error && <Pending>Loading scan timeline…</Pending>}
    {error && <div className="err" role="alert">Could not load scan history. {error} <ActionButton className="btn ghost" working="Loading…" onClick={() => load(page?.next || "")}>Retry</ActionButton></div>}
    {page?.checks.length === 0 && <p className="mute">No individual scans are available for this finding.</p>}
    {!!page?.checks.length && <div className="tl">
      {page.checks.map((scan) => <div key={scan.run} className={`it ${scan.status}`}>
        <Badge v={scan.status} /> <b>{CHECK_TIME_LABEL[scan.time_kind]} {fmt(scan.at)}</b>
        <div className="mute">Run {scan.run}</div>
        {scan.status === "RESOLVED" && scan.run?.includes("-evt-") ? <div className="mute">Marked as resolved by Audit after Compass rechecked the resource configuration.</div> : SCAN_STATUS_TEXT[scan.status] && <div className="mute">{SCAN_STATUS_TEXT[scan.status]}</div>}
        <ScanEvidence findingKey={findingKey} scan={scan} />
      </div>)}
    </div>}
    {page?.next && !error && <ActionButton className="btn ghost" working="Loading older scans…" onClick={() => load(page.next)}>Load older scans</ActionButton>}
  </>;
}

function FindingDrawer({ f: summary, onClose, onChanged, onTrackerChanged, onRefresh, showScanEvidence, showScanTimeline, initialAction }) {
  const [detail, setDetail] = useState(null);
  const [detailError, setDetailError] = useState("");
  const [detailBusy, setDetailBusy] = useState(Boolean(summary.snapshot));
  const f = { ...summary, ...detail, tracker: summary.tracker };
  const [scanRevision, setScanRevision] = useState(0);
  useEffect(() => {
    if (!summary.snapshot) return;
    let active = true;
    loadFindingByKey(summary.key)
      .then((value) => { if (active) setDetail(value); })
      .catch((error) => { if (active) setDetailError(error.message); })
      .finally(() => { if (active) setDetailBusy(false); });
    return () => { active = false; };
  }, [summary.snapshot, summary.key]);
  const guide = nistCatalog[String(f.rule_id).replace(/^NIST-/, "")];
  const cli = guide?.cli && /^ocid1\.[a-z0-9.-]+$/i.test(f.resource_id) && /^[a-z0-9-]+$/.test(f.region)
    ? "oci " + guide.cli.replace("{id}", f.resource_id) + " --region " + f.region + " --auth security_token --profile compass" : "";
  const seg = f.segments || [], open = seg.filter((s) => s.status === "OPEN");
  const scans = open.reduce((n, s) => n + s.runs, 0);
  return (
    <Drawer onClose={onClose} dismissOutside>
      <h2>{f.rule_id} · {f.rule_name}</h2>{findingCheck(f) && <p><b>Check</b> {findingCheck(f)}</p>}
      <div className="chips2 finding-badges"><Badge v={f.severity} /> <Badge v={f.status} /> {f.status === "SUPPRESSED" && f.scanStatus && f.scanStatus !== "OPEN" && <Badge v={f.scanStatus} />} <CategoryBadges item={f} /></div>
      <div className="finding-actions">
        <ActionButton className="btn ghost" working="Refreshing…" disabled={detailBusy} onClick={async () => {
          setDetailError("");
          try {
            if (canLoadFindingByKey()) setDetail(await loadFindingByKey(f.key));
            else await onRefresh();
            setScanRevision((revision) => revision + 1);
          } catch (error) { setDetailError(error.message); }
        }}>Refresh finding</ActionButton>
      </div>
      {detailBusy && <p className="mute"><Pending>Loading finding details…</Pending></p>}
      {detailError && <p className="err" role="alert">{detailError}</p>}
      <div className="finding-summary">
        <section>
          <h3>Affected resource</h3>
          {f.resource_name && f.resource_name !== f.resource_id ? <div className="finding-resource"><b>{f.resource_name}</b></div> : null}
          <div className="mute">{[f.resource_type?.replace(/_/g, " "), f.region, compLabel(f.compartment_path)].filter(Boolean).join(" · ")}</div>
          {f.resource_id ? <div className="resource-ocid-line"><ResourceOcid id={f.resource_id} name={f.resource_name} region={f.region} /></div> : <div className="mute">Resource OCID unavailable</div>}
          {f.state && <div><StateChip s={f.state} /> <span className="mute">at the last scan</span></div>}
        </section>
        <section>
          <h3>What failed</h3>
          {f.rule_id === "NIST-AC-3.1" && f.details && <ParEvidence details={f.details} />}
          <p>{f.message || f.description || "The scan flagged this resource for the rule above."}</p>
        </section>
        <section>
          {guide && <><h3>What Compass checked</h3><p>{guide.rule}</p><p className="mute">{guide.reads}</p>
            {f.details && Object.keys(f.details).length > 0 && <><b>Recorded observations</b><pre><OcidText value={JSON.stringify(f.details, null, 2)} /></pre></>}
          </>}
          <h3>How to fix it</h3>
          <p>{guide?.remediation || f.remediation || "This rule has no remediation instructions. Ask the rule owner what needs to change."}</p>
          {guide && <><b>Verify the change</b><p>{guide.verify}</p>
            {cli && <details><summary>Check current settings with OCI CLI</summary><p>Use your own security-token profile if its name differs. This reads the current OCI configuration.</p><pre>{cli}</pre></details>}
          </>}
        </section>
      </div>
      {onTrackerChanged && f.resource_id && <ResourceTracker key={f.resource_id} resourceId={f.resource_id} resourceName={f.resource_name} tracker={f.tracker} api={adminApi} onChanged={onTrackerChanged} />}
      <FindingStatusBox f={f} onChanged={(key, item) => {
        setDetail((value) => value ? manual(value, item) : value);
        onChanged(key, item);
      }} initialAction={initialAction} />
      {f.status === "DISABLED" && <p role="note"><strong>Rule disabled.</strong> Compass will not run this rule to update the finding.</p>}
      {f.description && f.description !== f.message && <div className="explain">
        <div className="sec" style={{ marginTop: 0 }}>What this means</div>
        <div>{f.description}</div>
      </div>}
      {seg.length > 0 && <><div className="sec">How often</div>
      <div className="fcard occ">
        <div className="big"><b>{scans}</b><span> scan{scans === 1 ? "" : "s"} found this issue</span></div>
        {(f.firstSeen || f.lastSeen) && <div className="mute">{f.firstSeen && <>First found {fmt(f.firstSeen)}</>}
          {f.firstSeen && f.lastSeen && " · "}{f.lastSeen && <>Last seen {fmt(f.lastSeen)}</>}</div>}
      </div></>}
      {(f.manual_history || []).length > 0 && <><div className="sec">Admin activity</div><div className="tl" style={{ marginBottom: 8 }}>
        {f.manual_history.map((h, i) => <div key={i} className="it"><b>{fmt(h.at)}</b> · {h.by === "scan" ? "A scan" : h.by || (h.action === "exception expired, reopened" ? "Review date" : "An admin")} <b>{h.action === "updated ownership" ? "updated tracker" : h.action}</b>{h.reason ? <span className="mute"> — {h.reason}</span> : null}</div>)}
      </div></>}
      {!showScanTimeline && <><div className="sec">Scan history</div>
      {seg.length ? <SegmentBar f={f} /> : <p className="mute">No scan history is available for this finding.</p>}
      <div className="tl">
        {seg.map((s, i) => (
          <div key={i} className={`it ${s.status}`}>
            <Badge v={s.status} /> <b>{fmt(s.from)}</b>
            <div className="mute">{s.status === "OPEN" ? <>{seg[i - 1]?.status === "RESOLVED" && "Reopened by scan. "}Found in <b>{s.runs}</b> scan{s.runs > 1 ? "s" : ""} in a row, last on {fmt(s.to)}</> : SCAN_STATUS_TEXT[s.status]}</div>
            {showScanEvidence && (s.status === "RESOLVED" || s.source) &&
              <ScanEvidence key={scanRevision} findingKey={f.key} scan={s} />}
          </div>
        ))}
      </div></>}
      {showScanTimeline && <FindingScanTimeline key={scanRevision} findingKey={f.key} />}
      {!guide && f.details && <><div className="sec">Details</div><pre><OcidText value={JSON.stringify(f.details, null, 2)} /></pre></>}
      {f.logic && <details style={{ marginTop: 14 }}><summary className="mute">Exact rule logic (how this is evaluated)</summary><pre><OcidText value={JSON.stringify(f.logic, null, 2)} /></pre></details>}
    </Drawer>
  );
}
// Link a scan change to Audit only when a recorded event or request ID matches.
const ms = (t) => new Date(t).getTime();
function changeFor(a, changes) {
  return changes.find((c) => (c.audit_events || []).some((e) =>
    (a.event_id && e.event_id === a.event_id) || (a.request_id && e.request_id === a.request_id)));
}
function pairTimeline(r) {
  const acts = r.activity || [], chs = r.changes || [], paired = new Set();
  const withChange = acts.map((a) => { const c = changeFor(a, chs); if (c) paired.add(c.change_id); return { a, c }; });
  const shownAt = new Map();                                      // a change's values appear once, under its latest event
  for (const e of withChange) if (e.c && (!shownAt.has(e.c.change_id) || ms(e.a.event_time) > ms(shownAt.get(e.c.change_id).event_time))) shownAt.set(e.c.change_id, e.a);
  const out = withChange.map(({ a, c }) => ({ t: a.event_time, a, c, show: c && shownAt.get(c.change_id) === a }));
  for (const c of chs) if (!paired.has(c.change_id)) out.push({ t: c.changed_at, c, show: true });
  return out.concat(findingMilestones(r.findings)).sort((x, y) => ms(y.t) - ms(x.t));
}
function TimelineEntry({ e }) {
  if (e.milestone) return <div className="it"><span className="mute">{fmt(e.t)}</span> {e.milestone}</div>;
  if (!e.a) return <ChangeItem c={e.c} />;
  return (
    <div className="tl-entry">
      <ActivityItem a={e.a} />
      {e.c && e.show && <div style={{ margin: "2px 0 10px 12px" }}><ChangeValues change={e.c} ignored={new Set(e.a.ignoredMatches)} /></div>}
      {e.c && !e.show && <div className="hint" style={{ marginLeft: 12 }}>Included in the change recorded at {fmt(e.c.changed_at)}.</div>}
      {!e.c && !hasIdentityEvidence(e.a) && <div className="hint" style={{ marginLeft: 12 }}>No linked field changes were captured for this event.</div>}
    </div>
  );
}
const RESOURCE_HISTORY_PARTS = ["activity", "changes"];

function ResourceTimeline({ resource, loadHistory, changeOverrides, onActors, onActivity, onChange, heading }) {
  const [pages, setPages] = useState({});
  const request = useRef(null);
  const load = useCallback((parts, previous, signal) => {
    setPages(current => ({ ...current, ...Object.fromEntries(parts.map(part => [part,
      { ...current[part], loading: true, error: null }])) }));
    return Promise.all(parts.map(async part => {
      try {
        const data = await loadResourceHistoryPage(resource.id, part, previous[part]?.data, signal);
        if (!signal.aborted) setPages(current => ({ ...current, [part]: { data } }));
      } catch (error) {
        if (!signal.aborted) setPages(current => ({ ...current, [part]: { data: current[part]?.data, error: error.message } }));
      }
    }));
  }, [resource.id]);
  useEffect(() => {
    if (!loadHistory) return;
    const controller = new AbortController();
    request.current = controller;
    load(RESOURCE_HISTORY_PARTS, {}, controller.signal);
    return () => { controller.abort(); request.current = null; };
  }, [load, loadHistory]);

  const timeline = useMemo(() => {
    if (!loadHistory) return pairTimeline(resource);
    const settings = pages.activity?.data?.settings;
    const ignored = new Set(currentIgnoredFields(
      [...(settings?.ignore_fields || []), ...Object.values(settings?.categories || {}).flat()], settings?.transitions || {}));
    const activity = foldActivity(pages.activity?.data?.rows || [])
      .map(row => categorizeActivity(row, ignored)).filter(row => !row.ignored);
    const changes = foldChanges(pages.changes?.data?.rows || [])
      .filter(change => !(changeOverrides[change.change_id] ?? change.suppressed));
    return pairTimeline({ activity, changes, findings: resource.findings });
  }, [loadHistory, resource, pages, changeOverrides]);
  const actorIds = useMemo(() => onActors ? JSON.stringify([...new Set(timeline
    .filter(entry=>entry.a?.source?.includes("audit"))
    .map(entry=>entry.a.actor?.principal_id).filter(id=>id?.startsWith("ocid1.")))].sort()) : "[]", [timeline,onActors]);
  useEffect(()=>{ if (onActors && pages.activity?.data) onActors(actorIds); },[onActors,actorIds,pages.activity?.data]);
  const busy = loadHistory && RESOURCE_HISTORY_PARTS.some(part => !pages[part] || pages[part].loading);
  const failed = RESOURCE_HISTORY_PARTS.filter(part => pages[part]?.error);
  const more = RESOURCE_HISTORY_PARTS.filter(part => pages[part]?.data?.next != null);
  const errors = [...new Set(failed.map(part => pages[part].error))];
  const loadParts = parts => request.current && load(parts, pages, request.current.signal);
  return <>
    <div className="sec">{heading || (resource.resource_type === "iam_policy" ? "Policy history" : "Timeline")}{(!busy || timeline.length > 0) && ` (${timeline.length})`}</div>
    <div className="tl">{timeline.map((e, i) => <React.Fragment key={e.key || (e.a?.event_id || e.c?.change_id) + i}>
      <TimelineEntry e={e} />
      {(onActivity || onChange) && <div className="row">
        {e.a && onActivity && <button className="btn ghost sm" onClick={()=>onActivity(e.a)}>{e.a.source?.includes("audit") ? "View Audit event" : "View activity"}</button>}
        {e.c && onChange && <button className="btn ghost sm" onClick={()=>onChange(e.c)}>View configuration change</button>}
      </div>}
    </React.Fragment>)}</div>
    {busy && <Pending>Loading resource history…</Pending>}
    {errors.length > 0 && <div className="row">
      <span role="alert">{errors.join(" ")}</span>
      <button className="btn ghost sm" disabled={busy} onClick={() => loadParts(failed)}>Retry history</button>
    </div>}
    {!busy && !failed.length && !timeline.length && !more.length && <div className="mute">No recorded history for this resource.</div>}
    {!busy && !failed.length && more.length > 0 &&
      <button className="btn ghost sm" onClick={() => loadParts(more)}>Load older history</button>}
  </>;
}

function ResourcePanel({r,view,demo,loadHistory,scope,path}) {
  const [data,setData]=useState(null),[error,setError]=useState("");
  const [days,setDays]=useState(7);
  useEffect(()=>{
    const c=new AbortController();
    setData(null);setError("");
    async function read(){
      if(view==="Activity"){
        if(!loadHistory)return {rows:r.activity||[]};
        return loadResourceHistoryPage(r.id,"activity",null,c.signal);
      }
      if(demo)return view==="Configuration"?{fields:{name:r.name,region:r.region,resource_type:r.resource_type}}:{};
      if(view==="Configuration")return adminApi("GET","resource-snapshot?"+new URLSearchParams({id:r.id}),null,c.signal);
      const day=n=>new Date(Date.now()-86400000*n).toISOString().slice(0,10);
      const query=new URLSearchParams({from:day(days),to:day(1),resourceOcid:r.id});
      let disks=[],notice="";
      if(r.id.startsWith("ocid1.instance.")){
        try{
          const location=new URLSearchParams({scope:scope||"",path:path||"",region:r.region});
          const graph=await adminApi("GET","dependencies?"+location,null,c.signal);
          const nodes=new Map(graph.nodes.map(n=>[n.id,n]));
          const vm=nodes.get(r.id);
          disks=(vm?.uses||[]).map(id=>nodes.get(id)).filter(n=>["Boot volume","Block volume"].includes(n?.type));
          if(!vm||graph.warnings?.length)notice="Storage coverage may be incomplete.";
        }catch(e){
          if(c.signal.aborted)throw e;
          notice="Could not load storage attachments. Showing direct charges only.";
        }
      }
      if(disks.length)query.set("storageOcids",disks.map(n=>n.id).join(","));
      const cost=await adminApi("GET","finops-dashboard?"+query,null,c.signal);
      return {...cost,disks,notice};
    }
    read().then(v=>{if(!c.signal.aborted)setData(v)}).catch(e=>{if(!c.signal.aborted)setError(e.message)});
    return ()=>c.abort();
  },[r.id,r.region,days,view,demo,loadHistory,scope,path]);
  const rows=(data?.rows||[]).filter(a=>a.resource?.id===r.id&&!a.ignored);
  const amounts=data?.charts?.day||[];
  const charges=new Map(data?.charts?.resource||[]);
  const money=value=>Number(value).toLocaleString(undefined,{maximumFractionDigits:6})+" "+data.currency;
  const fields=Object.entries(data?.fields||{});
  return <section className="r360-pane">
    <h3>{view==="Activity"?"Recent actors and operations":view==="Configuration"?"Saved configuration":"Resource cost"}</h3>
    {view==="Cost"&&<select aria-label="Cost window" value={days} onChange={e=>setDays(+e.target.value)}>{[7,14,30].map(n=><option key={n} value={n}>Last {n} complete UTC days</option>)}</select>}
    {data?.notice&&<p className="od-note">{data.notice}</p>}
    {error?<p role="alert">{error}</p>:!data?<p role="status">Loading…</p>:view==="Configuration"?<>
      <p className="mute">Selected fields from the last saved inventory{data.lastSeen?" · "+fmt(data.lastSeen):""}{data.deleted?" · Deleted":""}</p>
      {!fields.length&&<p>No saved configuration fields are available for this resource.</p>}
      <dl>{fields.map(([k,v])=><React.Fragment key={k}><dt>{k.replaceAll("_"," ")}</dt><dd><OcidText value={Array.isArray(v)?v.join(", "):String(v)}/></dd></React.Fragment>)}</dl>
    </>:view==="Activity"?<>
      <p className="mute">Observed activity in the latest loaded events. This view does not establish effective IAM permissions.</p>
      {!rows.length&&<p>No recent activity available for this resource.</p>}
      {rows.map((a,i)=><div key={a.event_id||i} className="r360-event"><strong>{a.event_name||a.operation||a.category||"Activity"}</strong><span>{a.actor?.principal_name||a.actor?.principal_id||"Unknown actor"}</span><small>{fmt(a.event_time)}</small></div>)}
    </>:data.resources>0&&amounts.length?<>
      <h2>{money(data.total)}</h2>
      <p className="mute">{data.disks?.length?"Instance and currently attached storage":"Direct charges"} · {data.availableDays?.length??"—"} of {days} billing days available</p>
      {!!data.disks?.length&&<>
        <p>Storage amounts cover the whole period, including any time a volume was shared or attached elsewhere.</p>
        {[{id:r.id,name:r.name,type:"Instance"},...data.disks].map(n=><div className="r360-event" key={n.id}>
          <span>{n.type}</span><span>{n.name}</span><strong>{charges.has(n.id)?money(charges.get(n.id)):"No billing rows"}</strong>
        </div>)}
        <h3>Daily total</h3>
      </>}
      {amounts.map(([day,value])=><div className="r360-event" key={day}><span>{day}</span><meter aria-label={day} min={Math.min(0,...amounts.map(x=>+x[1]))} max={Math.max(.0001,...amounts.map(x=>+x[1]))} value={Number(value)}/><strong>{data.availableDays&&!data.availableDays.includes(day)?"Unavailable":money(value)}</strong></div>)}
    </>:<p>{data.availableDays?.length?"No charges attributed to this resource or its loaded attachments during this period. OCI may bill related resources separately.":"No billing days are available for this period."}</p>}
  </section>;
}


function ResourceDrawer({ r:original, resources, trackers, demo, allowMap, onClose, openFinding, onTrackerChanged, loadHistory, changeOverrides }) {
  const [trail,setTrail]=useState(()=>demo&&location.hash==="#drill"&&original.id==="sub"
    ? [original,demoResources().find(n=>n.id==="api")] : [original]);
  const [view,setView]=useState(()=>demo&&original.id==="sub"&&["#dependencies","#drill"].includes(location.hash)?"Dependencies":"Overview");
  const focus=trail.at(-1);
  const r=focus.id===original.id?original:resources.find(item=>item.id===focus.id)||focus;
  const tracker=trackers?.[r.id];
  const scope=original.compartment_id||original.findings[0]?.compartment_id||
    original.changes[0]?.resource?.compartment_id||original.activity[0]?.resource?.compartment_id;
  const choose=node=>setTrail(current=>drill(current,{...node,resource_type:node.type,
    region:original.region,compartment_path:node.type==="Referenced resource"?"":original.compartment_path,
    findings:[],activity:[],changes:[],findingsIncomplete:true}));
  const title=useRef(null);
  useEffect(()=>{const drawer=title.current?.closest(".drawer");if(drawer)drawer.scrollTop=0;},[r.id,view]);
  return (
    <Drawer onClose={onClose} dismissOutside wide>
      {trail.length>1&&<div className="dep-path" aria-label="Resource path">
        <button onClick={()=>setTrail(trail.slice(0,-1))}>← Back</button><span>│</span>
        {trail.map((n,i)=>i===trail.length-1?<span key={n.id}>{n.name||n.id}</span>:
          <React.Fragment key={n.id}><button onClick={()=>setTrail(trail.slice(0,i+1))}>{n.name||n.id}</button><span>›</span></React.Fragment>)}
      </div>}
      <div className="r360-label">Resource 360°</div>
      <h2 ref={title}>{!r.name || r.name === r.id ? "Resource details" : <OcidText value={r.name} />}</h2>
      <div className="mute">{[r.resource_type === "iam_group" ? "IAM group" : r.resource_type === "iam_user" ? "IAM user" : r.resource_type?.replace(/_/g, " "),
        r.region, r.compartment_path && compLabel(r.compartment_path)].filter(Boolean).join(" · ")}</div>
      {demo&&r.uses?<div className="mute">Sample data</div>:
        <div className="resource-ocid-line"><ResourceOcid id={r.id} name={r.name} region={r.region} /></div>}
      <div className="r360-summary">
        <button onClick={()=>setView("Findings")}><span>Open findings</span><strong>{r.findingsIncomplete?"Partial":r.findings.filter(f=>["OPEN","NEW"].includes(f.status)).length}</strong></button>
        <div><span>Last loaded change</span><strong>{fmt(r.lastChange||r.changes[0]?.changed_at)||"Unavailable"}</strong></div>
        <div><span>Owner</span><strong>{tracker?.owner||"Unassigned"}</strong></div>
        <div><span>Ticket</span><strong>{tracker?.ticket||"None recorded"}</strong></div>
      </div>
      <div className="od"><div className="od-tabs">
        {["Overview","Timeline","Findings",...(allowMap?["Dependencies",...(!demo?["Attack Paths"]:[]),"Configuration"]:[]),"Activity",...(allowMap?["Cost"]:[])].map(v=>
          <button key={v} aria-pressed={view===v} onClick={()=>setView(v)}>{v}</button>)}
      </div></div>
      {["Activity","Configuration","Cost"].includes(view)?<ResourcePanel key={r.id+view} r={r} view={view} demo={demo} loadHistory={loadHistory} scope={scope} path={original.compartment_path}/>:
      allowMap&&!demo&&view==="Attack Paths"?<Intelligence key={r.id} api={adminApi} admin resource={r} region={original.region} scope={scope} path={original.compartment_path}/>:
      allowMap&&view==="Dependencies"?<DependencyMap api={adminApi} resource={r} scope={scope} path={original.compartment_path}
        region={original.region} demo={demo} choose={choose} details={()=>setView("Overview")}/>:<>
      {view==="Timeline"&&<section aria-label="Resource timeline">
      <ResourceTimeline key={r.id} resource={r} loadHistory={loadHistory} changeOverrides={changeOverrides} />
      </section>}
      {view!=="Timeline"&&<>
      {onTrackerChanged && <ResourceTracker key={r.id} resourceId={r.id} resourceName={r.name} tracker={tracker} api={adminApi} onChanged={onTrackerChanged} />}
      <div className="sec">Findings ({r.findingsIncomplete ? "partial" : r.findings.length})</div>
      {r.findings.length ? (
        <ResizableTable layout="resource-findings"><thead><tr><th>Severity</th><th>Rule</th><th>Status</th><th>First seen</th><th>Actions</th></tr></thead><tbody>{r.findings.map((f) => (
          <tr key={f.key}>
            <td><Badge v={f.severity} /></td><td>{f.rule_id} {f.rule_name}</td><td><Badge v={f.status} /></td><td className="mute">{fmt(f.firstSeen)}</td>
            <td><div className="row">
              <button className="btn ghost" onClick={() => openFinding(f)}>Details</button>
              {adminSettings()?.enabled && ["OPEN", "NEW"].includes(f.status) &&
                <button className="btn ghost" onClick={() => openFinding(f, "suppress")}>Suppress</button>}
            </div></td>
          </tr>))}</tbody></ResizableTable>
      ) : <div className="mute">{r.findingsIncomplete ? "Findings for this resource are still incomplete." : "No findings in the loaded period."}</div>}

      </>}
      </>}
    </Drawer>
  );
}

// ------------------------------------------------------------------ tabs
const CAT_COLORS = { "Password & credentials": "#b42318", "IAM policies": "#d9480f", "Network security": "#2f5bea", "Users & groups": "#6941c6", "Encryption keys": "#2b7a4b" };
const CatBadge = ({ v }) => <span className="badge" style={{ background: CAT_COLORS[v] || "#667085" }}>{activityCategoryLabel(v)}</span>;
function ActivityItem({ a }) {
  const who = a.identity?.actor || a.actor?.principal_name || a.actor?.principal_id || null;
  const summary = identitySummary(a);
  const ignored = new Set(a.ignoredMatches || []);
  const source = { "audit-log": "OCI Audit", "events-service": "OCI Events", "events-service + audit-log lookup": "OCI Events · caller from OCI Audit" }[a.source] || a.source;
  const actorNote = a.source === "events-service" ? "OCI Events did not include a caller identity. Check OCI Audit for this operation." : a.actor_note || "No caller identity was recorded.";
  return (
    <div className="it">
      <CatBadge v={a.category} /> <b>{fmt(a.event_time)}</b>
      <div><b>{summary || a.label}</b>{a.resource?.name && !summary.includes(a.resource.name) ? <> — {a.resource.name}</> : null}</div>
      {a.identity?.domain && <div className="mute">Identity domain · <OcidText value={a.identity.domain} /></div>}
      <div className="mute">{compLabel(a.compartment_path)} · {who ? <>by <OcidText value={who} /></> : "user not recorded"}{a.actor?.ip_address ? ` · ${a.actor.ip_address}` : ""}{a.actor?.auth_type ? ` · ${a.actor.auth_type}` : ""}{source ? ` · via ${source}` : ""}</div>
      {!who && <div className="hint">{actorNote}{a.request_id ? <> Request <span className="mono">{a.request_id}</span>.</> : null}</div>}
      {a.identity && <IdentityDetails fields={a.identity.fields} ignored={ignored} groups={[
        ["Members added", a.identity.members_added], ["Members removed", a.identity.members_removed],
        [a.identity.members_total > a.identity.members_recorded?.length ? `Members in recorded update (first ${a.identity.members_recorded.length} of ${a.identity.members_total})` : "Members in recorded update", a.identity.members_recorded],
      ]} />}
      {a.audit_diff?.length > 0 && <div className="activity-audit-diff"><b>Field changes recorded by OCI Audit</b><DiffTable diff={a.audit_diff} ignored={ignored} /></div>}
      {Object.keys(a.details || {}).length > 0 && <details><summary className="hint">Technical audit details</summary><pre><OcidText value={JSON.stringify(a.details, null, 2)} /></pre></details>}
    </div>
  );
}
const ChangeDrawer = ({ c, onClose, openResource, onSuppress }) => (
  <Drawer onClose={onClose} dismissOutside wide>
    <h2>{!c.resource.name || c.resource.name === c.resource.id ? "Configuration change" : <OcidText value={c.resource.name} />}</h2>
    <div className="mute">{c.resource.resource_type} · {c.resource.region} · {compLabel(c.resource.compartment_path)}</div>
    <div className="resource-ocid-line"><ResourceOcid id={c.resource.id} name={c.resource.name} region={c.resource.region} /></div>
    {onSuppress&&<Intelligence key={c.change_id} api={adminApi} change={c} openResource={openResource}/>}
    <div className="tl"><ChangeItem c={c} /></div>
    <ActivityEvidence change={c} />
    <div className="row">
      <button className="btn ghost" onClick={() => openResource(c.resource.id)}>Full history of this resource →</button>
      {onSuppress && <ActionButton className="btn ghost" working="Saving…" onClick={() => onSuppress(c)}>{c.suppressed ? "Restore change" : "Suppress change"}</ActionButton>}
    </div>
  </Drawer>
);
function ActivityFieldSettings({ activity, current, onSave }) {
  const fields = activityFields(activity);
  const [draft, setDraft] = useState(null);
  const [saved, setSaved] = useState(false);
  const selection = draft ?? new Set(current);
  if (!fields.length) return null;
  const changed = fields.some((field) => selection.has(field) !== current.includes(field));
  return <details className="notice">
    <summary>Choose fields to suppress</summary>
    <p className="mute">Saving updates existing and future activity across all resources. Entries with both active and suppressed fields appear in both views.</p>
    {fields.map((field) => <label key={field} className="chk" style={{ overflowWrap: "anywhere" }}>
      <input type="checkbox" checked={selection.has(field)} onChange={(e) => {
        const next = new Set(selection);
        if (e.target.checked) next.add(field); else next.delete(field);
        setDraft(next);
        setSaved(false);
      }} /><span>{field}</span>
    </label>)}
    <div className="row">
      <ActionButton className="btn" working="Saving…" disabled={!changed} onClick={async () => {
        if (await onSave(fields, fields.filter((field) => selection.has(field)))) {
          setDraft(null);
          setSaved(true);
        }
      }}>Save suppressed fields</ActionButton>
      {saved && <span className="mute" role="status">Activity updated.</span>}
    </div>
  </details>;
}

const ActivityDrawer = ({ a, original, onClose, openResource, changes = [], linkedChange, onSuppressChange, ignored, categoryIgnores, onSaveIgnores }) => {
  const mine = a.resource?.id ? changes.filter((c) => c.resource?.id === a.resource.id) : [];
  const c = linkedChange || changeFor(a, mine);
  return <Drawer onClose={onClose} dismissOutside wide>
    <h2>{a.label}</h2>
    {a.resource?.id && <div className="resource-ocid-line"><ResourceOcid id={a.resource.id} name={a.resource.name} region={a.resource.region || a.region} /></div>}
    <div className="tl"><ActivityItem a={a} /></div>
    <ActivityEvidence event={a} change={c} />
    {onSaveIgnores && <ActivityFieldSettings activity={original} current={categoryIgnores} onSave={onSaveIgnores} />}
    {(c || !hasIdentityEvidence(a)) && <h3>{c ? "Linked configuration change" : "What changed"}</h3>}
    {c ? <div style={{ marginBottom: 10 }}><div className="mute">{fmt(c.changed_at)}</div><ChangeValues change={c} ignored={ignored} />
      {onSuppressChange && <ActionButton className="btn ghost" working="Saving…" onClick={() => onSuppressChange(c)}>{c.suppressed ? "Restore change" : "Suppress change"}</ActionButton>}</div>
      : !hasIdentityEvidence(a) && <div className="mute">No linked field changes were captured for this event.</div>}
    {a.resource?.id && <button className="btn ghost" onClick={() => openResource(a.resource.id)}>Full history of this resource →</button>}
  </Drawer>;
};

function TimelineView({ a, canInvestigate, original, events, onSelect, openCompartment, openResource, changes, ignored, categoryIgnores, onSaveIgnores }) {
  const mine = a.resource?.id ? changes.filter((c) => c.resource?.id === a.resource.id) : [];
  const c = a.linked_configuration || changeFor(a, mine);
  const id = a.identity || {};
  const membership = [
    ["Members added", id.members_added], ["Members removed", id.members_removed],
    [id.members_total > id.members_recorded?.length ? `Members in recorded update (first ${id.members_recorded.length} of ${id.members_total})` : "Members in recorded update", id.members_recorded],
  ];
  const identityNote = (id.address_changed || id.member) && identitySummary(a);
  const extraEvidence = membership.some(([, values]) => values?.length) || identityNote ? <>
    {identityNote && <p className="mute">{identityNote}</p>}
    <IdentityDetails groups={membership} ignored={ignored} />
  </> : null;
  return <ActivityTimeline event={a} events={events} ignored={ignored} onSelect={onSelect} onCompartment={openCompartment} onResource={openResource}
      suppression={onSaveIgnores && <ActivityFieldSettings key={a.event_id} activity={original} current={categoryIgnores} onSave={onSaveIgnores} />}
      extraEvidence={extraEvidence} intelligence={onSaveIgnores&&<Intelligence key={a.event_id} api={adminApi} admin={canInvestigate} change={a}/>}
      linkedEvidence={c && <><p className="mute">{fmt(c.changed_at)}</p><ChangeValues change={c} ignored={ignored} /></>} />;
}

function ManageSuppressedFields({ fields, onSave }) {
  const [open, setOpen] = useState(false);
  const [draft, setDraft] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(null);
  const panel = useRef(null);
  const close = useCallback(() => setOpen(false), []);
  useDismissOutside(panel, open ? close : null);
  const save = async (field, suppress) => {
    if (saving) return false;
    setSaving({ field, suppress });
    try { return await onSave([field], suppress ? [field] : []); }
    finally { setSaving(null); }
  };
  const add = async (event) => {
    event.preventDefault();
    const field = draft.trim();
    if (!/^[A-Za-z0-9_:-]+(\.[A-Za-z0-9_:-]+)*$/.test(field) || field.length > 200) {
      setError("Enter an exact field name or dotted path.");
      return;
    }
    if (fields.includes(field)) {
      setError("This field is already suppressed.");
      return;
    }
    if (await save(field, true)) setDraft("");
  };
  return <div className="manage-ignored-fields" ref={panel}>
    <button type="button" className="btn ghost" aria-expanded={open} aria-controls="ignored-fields-panel"
      onClick={() => setOpen((value) => !value)}>Manage suppressed fields</button>
    <div className="card" id="ignored-fields-panel" hidden={!open}>
      <p>Suppression and restoration apply to existing and future Activity across all resources.</p>
      <form className="row activity-field-form" onSubmit={add}>
        <label>Field to suppress <input value={draft} disabled={!!saving} onChange={(event) => { setDraft(event.target.value); setError(""); }} placeholder="eTag" maxLength={200} /></label>
        <ActionButton type="submit" className="btn" pending={saving?.suppress} working="Saving…" disabled={!draft.trim() || !!saving}>Suppress field</ActionButton>
      </form>
      {error && <p className="err" role="alert">{error}</p>}
      {fields.length ? <ul>{fields.map((field) => <li key={field}><code>{field}</code>
        <ActionButton className="btn ghost" working="Restoring…" disabled={!!saving} pending={saving?.field === field && !saving.suppress} onClick={() => save(field, false)}>Restore field</ActionButton>
      </li>)}</ul> : <p className="mute">No fields are currently suppressed.</p>}
    </div>
  </div>;
}

function ViewToggle({ label, alternate, active, onChange }) {
  return <div className="view-toggle" role="group" aria-label={label}>
    <button type="button" aria-pressed={!active} onClick={() => onChange(false)}>Active</button>
    <button type="button" aria-pressed={active} onClick={() => onChange(true)}>{alternate}</button>
  </div>;
}

const findingCheck = f => (f.key || "").split("|").slice(2).join("|");

const ruleLabel = f => [f.rule_id, f.rule_name, findingCheck(f)].filter(Boolean).join(" · ");
function CompactRule({finding}) {
  const label=ruleLabel(finding);
  const chars=Array.from(label);
  return <span className="compact-rule" title={label} aria-label={label} tabIndex={0}>{chars.slice(0,30).join("")}{chars.length>30?"…":""}</span>;
}

const FINDING_COLS = [
  { key: "sev", label: "Severity", w: 8, get: (f) => f.severity, sort: (f) => SEV[f.severity] ?? 0, render: (f) => <Badge v={f.severity} /> },
  { key: "status", label: "Status", w: 8, filterable: false, get: (f) => f.status, render: (f) => <Badge v={f.status} /> },
  { key: "rule", label: "Rule", w: 20, get: ruleLabel, render: f=><CompactRule finding={f}/> },
  { key: "res", label: "Resource", w: 14, get: (f) => f.resource_name || f.resource_id,
    render: (f) => f.resource_name && f.resource_name !== f.resource_id ? <OcidText value={f.resource_name} /> :
      <ResourceOcid id={f.resource_id} short /> },
  { key: "state", label: "State", w: 7, get: (f) => f.state || "", render: (f) => <StateChip s={f.state} /> },
  { key: "type", label: "Type", w: 9, get: (f) => f.resource_type },
  { key: "comp", label: "Compartment", w: 14, get: (f) => compLabel(f.compartment_path) },
  { key: "region", label: "Region", w: 8, get: (f) => f.region },
  { key: "first", label: "First seen", w: 11, get: (f) => fmtS(f.firstSeen), sort: (f) => f.firstSeen || "" },
  { key: "last", label: "Last seen", w: 11, get: (f) => fmtS(f.lastSeen), sort: (f) => f.lastSeen || "" },
];

const findingText = (f) => [f.message, f.resource_id, f.description, f.remediation, f.tracker?.owner, f.tracker?.ticket, f.tracker?.notes].filter(Boolean).join(" ");

const RESOURCE_COLS = [
  { key: "name", label: "Resource", w: 18, get: (r) => r.name || r.id,
    render: (r) => r.name && r.name !== r.id ? <OcidText value={r.name} /> : "Unnamed resource" },
  { key: "type", label: "Type", w: 12, get: (r) => r.resource_type },
  { key: "ocid", label: "OCID", w: 11, get: (r) => r.id, render: (r) => <span className="mono">{shortOcid(r.id)}</span> },
  { key: "comp", label: "Compartment", w: 16, get: (r) => compLabel(r.compartment_path) },
  { key: "region", label: "Region", w: 9, get: (r) => r.region },
  { key: "worst", label: "Severity", w: 9, get: (r) => r.findingsIncomplete ? "—" : r.worst >= 0 ? sevName(r.worst) : "none", sort: (r) => r.worst, render: (r) => r.findingsIncomplete ? "—" : r.worst >= 0 ? <Badge v={sevName(r.worst)} /> : <span className="mute">none</span> },
  { key: "open", label: "Open", w: 5, get: (r) => r.findingsIncomplete ? "—" : r.openFindings, sort: (r) => r.openFindings },
  { key: "all", label: "Findings", w: 7, get: (r) => r.findingsIncomplete ? "—" : r.findings.length, sort: (r) => r.findings.length },
  { key: "chg", label: "Changes", w: 7, get: (r) => r.changesIncomplete ? "—" : r.changes.length, sort: (r) => r.changes.length },
  { key: "last", label: "Last change", w: 8, get: (r) => r.changesIncomplete ? "—" : fmtS(r.lastChange), sort: (r) => r.lastChange || "" },
];


const feedTypes = { event: "Activity event", configuration: "Configuration change", linked: "Activity + configuration" };
const feedResource = (row) => row.event?.resource || row.change?.resource;
function feedTarget(row) {
  const resources = [row.event?.resource, row.change?.resource].filter(Boolean);
  const name = resources.map(r => r.name).find(n => n && !n.includes("ocid1."));
  if (name) return name;
  const kind = resources.map(r => r.resource_type || r.id?.match(/^ocid1\.([^.]+)/)?.[1]).find(Boolean);
  return kind ? kind.replaceAll("_", " ").replace(/^./, c => c.toUpperCase()) : "Unspecified target";
}

const feedActor = ({ event, change }) => change?.actor?.context ? ((change.actor.principal_name || change.actor.principal_id || change.actor.display_label) + " (" + change.actor.context + ")") : event?.identity?.actor || event?.actor?.principal_name || change?.actor?.principal_name ||
  event?.actor?.principal_id || change?.actor?.principal_id || event?.actor?.caller_name || change?.actor?.caller_name || "Not recorded";
const feedTitle = ({ event, change }) => {
  if (event) return identitySummary(event) || event.label || "Activity event";
  if (change.operation === "CREATED") return firstSeenByScan(change) ? "First seen by scan" : "Resource created";
  if (change.operation === "DELETED") return change.time_source==="audit" ? "Resource deleted" : "Resource missing from scan";
  const fields = [...new Set((change.diff || []).map(({ path }) => identityFieldNames[path] || path))];
  return fields.length ? fields.join(", ") : "Configuration updated";
};
function billingService(id="") {
  const kind=(id || "").split(".")[1] || "";
  if (["instance","instancepool","dedicatedvmhost","image","vnic"].includes(kind)) return "Compute";
  if (["user","group","policy","domain","dynamicgroup","compartment"].includes(kind)) return "IDENTITY_AND_ACCESS_MANAGEMENT";
  if (["volume","bootvolume","volumebackup","bootvolumebackup"].includes(kind)) return "BLOCK_STORAGE";
  if (["loadbalancer","networkloadbalancer"].includes(kind)) return "ORALB LOAD_BALANCER";
  if (kind==="bucket") return "OBJECT_STORAGE";
  if (["key","vault"].includes(kind)) return "KEY_MANAGEMENT";
  return kind;
}
const feedSearchText = ({ event, change }) => [event?.event_id, event?.request_id, event?.actor?.ip_address,
  event?.actor?.principal_id, event?.actor?.principal_name, event?.resource?.compartment_id, change?.resource?.compartment_id, event?.compartment_path, change?.compartment_path, event?.region, change?.region, activityCategoryLabel(event?.category), event?.resource?.id, change?.resource?.id,
  event?.service, change?.service, event?.event_name, event?.resource?.type, change?.resource?.type, billingService(event?.resource?.id || change?.resource?.id), JSON.stringify(event?.audit_diff || []), JSON.stringify(event?.identity || {}), JSON.stringify(change?.diff || [])]
  .filter(Boolean).join(" ");

const ACTIVITY_COLS = [
  { key: "when", label: "When", w: 13, get: (row) => fmtS(row.when), sort: (row) => Date.parse(row.when) || 0 },
  { key: "kind", label: "Type", w: 17, get: (row) => feedTypes[row.kind],
    render: (row) => <span className={`activity-feed-kind activity-feed-kind-${row.kind}`}>{feedTypes[row.kind]}</span> },
  { key: "what", label: "What happened", w: 24, get: feedTitle,
    render: (row) => <button type="button" className="activity-feed-open" title="View details">{feedTitle(row)}</button> },
  { key: "res", label: "Target", w: 17, get: feedTarget,
    render: (row) => <span className="activity-name" title={feedTarget(row)}>{feedTarget(row)}</span> },
  { key: "comp", label: "Compartment", w: 15,
    get: (row) => compLabel(row.event?.compartment_path || feedResource(row)?.compartment_path) },
  { key: "who", label: "Who", w: 14,
    get: feedActor, render: (row) => <span className="activity-name" title={feedActor(row)}>{feedActor(row)}</span> },
];

// Placeholder while a page's data is on its way: the shape of the real page, blurred, with the spinner in front.
const SkelBars = ({ n = 12, h = 90 }) => <svg viewBox={`0 0 ${n * 22} ${h}`} className="skelsvg" preserveAspectRatio="none">{Array.from({ length: n }, (_, i) => <rect key={i} x={i * 22 + 3} y={h - (20 + ((i * 37) % 60))} width="16" height={20 + ((i * 37) % 60)} rx="3" />)}</svg>;
const SkelDonut = () => <svg viewBox="0 0 100 100" className="skelsvg"><circle cx="50" cy="50" r="34" fill="none" strokeWidth="16" strokeDasharray="90 124" /><circle cx="50" cy="50" r="34" fill="none" strokeWidth="16" strokeDasharray="50 164" strokeDashoffset="-95" className="b" /></svg>;
function SkelOverview() {
  return (<div>
    <div className="skelrow">{[0, 1, 2, 3, 4].map((i) => <div key={i} className="skelcard2 kpi"><i className="l s" /><i className="l big" /></div>)}</div>
    <div className="skelgrid">{[0, 1, 2, 3].map((i) => <div key={i} className="skelcard2"><i className="l s" /><SkelDonut /><i className="l" /><i className="l" /></div>)}</div>
  </div>);
}
function SkelTable() {
  return (<div>
    <div className="skelcard2">{Array.from({ length: 11 }, (_, i) => <div key={i} className="skelline"><i className="l" style={{ width: `${18 + (i * 7) % 12}%` }} /><i className="l" style={{ width: `${30 + (i * 11) % 25}%` }} /><i className="l" style={{ width: "12%" }} /><i className="l" style={{ width: "10%" }} /></div>)}</div>
  </div>);
}
function Loading({ what, info, variant = "table" }) {
  return (<div className="skelwrap">
    <div className="skel" aria-hidden>{variant === "overview" ? <SkelOverview /> : <SkelTable />}</div>
    <div className="skelcard card loadbox"><Pending size={26}>{what}{info && info.total ? ` ${info.loaded.toLocaleString()} of ${info.total.toLocaleString()}` : ""}</Pending></div>
  </div>);
}
const SEV_COLORS = { CRITICAL: "#b42318", HIGH: "#d9480f", MEDIUM: "#b7791f", LOW: "#2b7a4b", INFO: "#667085", UNRATED: "#6a7894" };
const PALETTE = ["#2f5bea", "#12a594", "#e8590c", "#7048e8", "#c2255c", "#2b8a3e", "#f08c00", "#0b7285"];
const DIMS = [
  { key: "sev", title: "Open findings by severity", get: (f) => f.severity, order: [...Object.keys(SEV), "UNRATED"], color: (v) => SEV_COLORS[v] },
  { key: "comp", title: "By compartment", filter: "Compartment", all: "All compartments", get: (f) => compLabel(f.compartment_path), top: 7 },
  { key: "type", title: "By resource type", filter: "Resource type", all: "All resource types", get: (f) => f.resource_type || "Unknown resource type", top: 7 },
  { key: "region", title: "By region", filter: "Region", all: "All regions", get: (f) => f.region || "Unknown region", top: 7 },
];

function Donut({ title, slices, total, selected, onPick, unit = "findings", empty = "No open findings for this selection." }) {
  const R = 58, C = 2 * Math.PI * R;
  let acc = 0;
  return (
    <div className={`card donut${selected ? " donut-selected" : ""}`}>
      <div className="sec" style={{ margin: "0 0 8px" }}>{title}</div>
      <div className="dwrap">
        <svg viewBox="0 0 160 160" width="170" height="170" role="img" aria-label={title}>
          <circle cx="80" cy="80" r={R} fill="none" stroke="#eef0f3" strokeWidth="24" />
          {slices.map((s) => {
            const len = total ? (s.n / total) * C : 0, off = acc; acc += len;
            const value = s.value ?? s.label;
            const dim = selected && selected !== value;
            const picked = selected === value;
            const angle = ((off + len / 2) / C) * Math.PI * 2 - Math.PI / 2;
            const dx = picked && len < C ? 8 * Math.cos(angle) : 0;
            const dy = picked && len < C ? 8 * Math.sin(angle) : 0;
            return (
              <g key={value} style={{ transform: `translate(${dx}px, ${dy}px)`, transition: "transform .18s ease-out" }}>
              <circle cx="80" cy="80" r={R} fill="none" stroke={s.color} strokeWidth={picked ? 28 : 24}
                strokeDasharray={`${Math.max(len - 1, 0)} ${C - Math.max(len - 1, 0)}`} strokeDashoffset={-off} transform="rotate(-90 80 80)"
                opacity={dim ? 0.25 : 1} style={{ cursor: s.pickable === false ? "default" : "pointer", transition: "opacity .15s, stroke-width .18s" }}
                onClick={() => s.pickable !== false && onPick(value)}><title>{`${s.label}: ${s.n}`}</title></circle></g>);
          })}
          <text x="80" y="78" textAnchor="middle" fontSize="26" fontWeight="650" fill="#1c2430">{total}</text>
          <text x="80" y="96" textAnchor="middle" fontSize="11" fill="#667085">{unit}</text>
        </svg>
        <div className="legend">
          {slices.map((s) => (
            <div key={s.value ?? s.label} className={"lg" + (selected === (s.value ?? s.label) ? " on" : "") + (s.pickable === false ? " off" : "")}
              role={s.pickable === false ? undefined : "button"} tabIndex={s.pickable === false ? undefined : 0}
              aria-pressed={s.pickable === false ? undefined : selected === (s.value ?? s.label)}
              onKeyDown={(event) => {
                if (s.pickable === false || ![" ", "Enter"].includes(event.key)) return;
                event.preventDefault();
                onPick(s.value ?? s.label);
              }}
              onClick={() => s.pickable !== false && onPick(s.value ?? s.label)} title={s.label}>
              <i style={{ background: s.color }} /><span className="nm">{s.label}</span><b>{s.n}</b><span className="mute">{total ? Math.round((s.n / total) * 100) : 0}%</span>
            </div>))}
          {!slices.length && <div className="mute">{empty}</div>}
        </div>
      </div>
    </div>
  );
}

function ScopeBar({ sel, setSel, note }) {
  const chips = DIMS.filter((d) => sel[d.key]);
  if (!chips.length && !sel.cis) return null;
  return (
    <div className="scope">
      <span className="mute">{note || "Filtered to"}</span>
      {sel.cis && <button className="chip" onClick={()=>setSel({...sel,cis:null})}>CIS · {sel.cis} ✕</button>}
      {chips.map((d) => <button key={d.key} className="chip" onClick={() => setSel({ ...sel, [d.key]: null })}>{d.key === "sev" ? "Severity" : d.key === "comp" ? "Compartment" : d.key === "type" ? "Type" : "Region"}: <b>{sel[d.key]}</b> ✕</button>)}
      <button className="btn ghost" onClick={() => setSel({})}>Clear all</button>
    </div>
  );
}

// Each donut shows the open findings that match every selection EXCEPT its own, so picking a compartment
// re-slices severity/type/region, while the compartment donut keeps showing all compartments (the picked one highlighted).
function AccessDonut({onPick}) {
  const [counts,setCounts]=useState(null),[error,setError]=useState("");
  useEffect(()=>{
    let active=true;
    const refresh=()=>adminApi("GET","access-overview").then(d=>{
      if(active){setCounts(d);setError("");}
    }).catch(e=>{if(active)setError(e.message);});
    refresh();
    const timer=setInterval(refresh,120000);
    return ()=>{active=false;clearInterval(timer);};
  },[]);
  if(error || !counts) return <div className="card"><div className="sec">Privileged Access</div><p role="status">{error || "Loading access reviews…"}</p></div>;
  const slices=[{label:"Attention Needed",n:counts["Attention Needed"],color:"#b96724"},
    {label:"Granted",n:counts.Granted,color:"#087a59"},
    {label:"Rejected requests",n:counts["Rejected requests"] || 0,color:"#ad3d55"}];
  return <Donut title="Privileged Access" unit="items" slices={slices} total={slices.reduce((n,slice)=>n+slice.n,0)} onPick={onPick}/>;
}

function OverviewTab({ onAccess, onCountSelection, cisScan, m, sel, setSel, matches, go, snapshotAt }) {
  const open = useMemo(() => m.findings.filter((f) => f.status === "OPEN"), [m]);
  const fin = open.filter((f) => matches(f, sel));
  const count = (rows) => rows.reduce((total, row) => total + (row.count ?? 1), 0);
  const total = count(fin);
  const groupedSelection = m.affected_resources != null && Object.values(sel).some(Boolean);
  const resources = m.affected_resources ?? new Set(fin.map((f) => f.resource_id)).size;
  const bySev = (s) => count(fin.filter((f) => f.severity === s));
  const pick = (dim) => (label) => setSel({ ...sel, [dim]: sel[dim] === label ? null : label });
  const charts = DIMS.map((d) => {
    const rows = open.filter((f) => matches(f, sel, d.key));
    const counts = new Map();
    for (const f of rows) counts.set(d.get(f), (counts.get(d.get(f)) || 0) + (f.count ?? 1));
    let entries = d.order ? d.order.filter((k) => counts.get(k) || sel[d.key] === k).map((k) => [k, counts.get(k) || 0]) : [...counts.entries()].sort((x, y) => y[1] - x[1]);
    if (d.top && entries.length > d.top + 1) {
      const keep = entries.slice(0, d.top); const chosen = sel[d.key];
      if (chosen && !keep.some(([k]) => k === chosen)) { const hit = entries.find(([k]) => k === chosen); if (hit) keep[keep.length - 1] = hit; }
      const rest = entries.filter((e) => !keep.includes(e));
      entries = [...keep, [`Other (${rest.length})`, rest.reduce((s, [, n]) => s + n, 0), false]];
    }
    const slices = entries.map(([label, n, pickable], i) => ({ label, n, pickable, color: d.color ? d.color(label, i) : pickable === false ? "#98a2b3" : PALETTE[i % PALETTE.length] }));
    return { d, slices, total: count(rows) };
  });
  const chartIds = [...(onAccess ? ["access"] : []), ...(cisScan ? ["cis"] : []), ...charts.map(c => c.d.key)];
  const [editing, setEditing] = useState(false);
  const [layout, setLayout] = useState(() => {
    try { const saved = JSON.parse(localStorage.getItem("compass.chartOrder")); return Array.isArray(saved) ? saved : []; } catch { return []; }
  });
  const order = [...new Set([...layout.filter(id => chartIds.includes(id)), ...chartIds])];
  function move(index, offset) {
    const next = [...order];
    [next[index], next[index+offset]] = [next[index+offset], next[index]];
    setLayout(next);
    try { localStorage.setItem("compass.chartOrder", JSON.stringify(next)); } catch {}
  }
  const kpis = [["Open findings", total], ["Critical", bySev("CRITICAL")], ["High", bySev("HIGH")], ["Medium", bySev("MEDIUM")], ["Low", bySev("LOW")],
    ...(bySev("UNRATED") ? [["Unrated", bySev("UNRATED")]] : []),
    ...(!m.problemChanges || (m.affected_resources != null && !Object.values(sel).some(Boolean)) ? [["Affected resources", groupedSelection ? null : resources]] : []),
    ["Config changes", m.changes.length], ["Activity events", m.activity.length]];
  if (m.problemChanges) kpis.push(["New in last scan", m.problemChanges.New || 0], ["Resolved in last scan", m.problemChanges.Resolved || 0]);
  return (<>
    <section className="overview-banner">
      <div><h2>Risk overview</h2><p>Explore findings by severity, resource type, compartment, and region.</p>
        {snapshotAt && <p className="risk-snapshot-time">Latest findings scan · {fmt(snapshotAt)}</p>}</div>
      <div className="overview-priority"><b>{(bySev("CRITICAL") + bySev("HIGH")).toLocaleString()}</b><span>Critical and high findings</span></div>
    </section>
    <div className="card overview-filters" role="group" aria-label="Overview filters">
      {DIMS.filter((d) => d.filter).map((d) => {
        const values = new Set(open.map(d.get));
        if (sel[d.key]) values.add(sel[d.key]);
        const options = [{ value: "", label: d.all }, ...[...values].sort((a, b) => a.localeCompare(b)).map((value) => ({ value, label: value }))];
        return <TimelinePicker key={d.key} label={d.filter} options={options} value={sel[d.key] || ""}
          onChange={(value) => setSel({ ...sel, [d.key]: value || null })} />;
      })}
    </div>
    <div className="grid stats">{kpis.map(([k, v]) => <div key={k} className="card stat" data-metric={k.toLowerCase()}><b>{v == null ? <button className="btn ghost" onClick={onCountSelection}>Count in selection</button> : v.toLocaleString()}</b><span>{k}</span></div>)}</div>
    <div className="scope" style={{ marginBottom: 6 }}>
      <span className="mute">Select a findings slice to filter the charts. Select an access slice to open its review list.</span>
      <span className="sp" />
      <button className="btn" onClick={() => go("findings")}>View {total} finding{total === 1 ? "" : "s"} →</button>
      {!m.problemChanges && <button className="btn" onClick={() => go("resources")}>{groupedSelection ? "View matching resources" : `View ${resources} resource${resources === 1 ? "" : "s"}`} →</button>}
    </div>
    <ScopeBar sel={sel} setSel={setSel} />
    <div className="scope"><span className="sp"/><button className="btn ghost" aria-pressed={editing} onClick={()=>setEditing(!editing)}>{editing ? "Done editing" : "Edit layout"}</button></div>
    <div className="grid dgrid">{order.map((id,index)=>{
      const chart = charts.find(c=>c.d.key===id);
      const title = chart?.d.title || (id==="access" ? "Privileged Access" : "CIS compliance");
      return <div key={id} className="overview-chart">
        {editing && <div className="chart-moves"><button className="btn ghost" disabled={!index} aria-label={"Move "+title+" earlier"} onClick={()=>move(index,-1)}>← Earlier</button>
        <button className="btn ghost" disabled={index===order.length-1} aria-label={"Move "+title+" later"} onClick={()=>move(index,1)}>Later →</button></div>}
        {id==="access" ? <AccessDonut onPick={onAccess}/> : chart ? <Donut title={title} slices={chart.slices} total={chart.total} selected={sel[id]} onPick={pick(id)} /> :
          <Donut title={title} unit="assessed" total={cisScan.counts.Met+cisScan.counts["Not met"]} selected={sel.cis} onPick={pick("cis")}
            slices={[{label:"Met",n:cisScan.counts.Met,color:"#087a59"},{label:"Not met",n:cisScan.counts["Not met"],color:"#bf432c"}]}/>}
      </div>;
    })}</div>
    {sel.cis === "Met" && !total && <p className="mute">Met controls have no open findings in this selection.</p>}
    {!open.length && <div className="card mute" style={{ marginTop: 12 }}>No open findings match.</div>}
  </>);
}

// ------------------------------------------------------------------ setup + shell
function Setup({ onLoad, busy, err, progress }) {
  const [fPar, setFPar] = useState(""), [hPar, setHPar] = useState(""), [days, setDays] = useState(14);
  const [files, setFiles] = useState([]);
  const go = (src) => onLoad(src, days);
  const fromPar = () => {
    const a = fPar && parSource(fPar, "findings bucket"), b = hPar && parSource(hPar, "history bucket");
    return go(a && b ? mergeSources(a, b) : a || b);
  };
  return (
    <div className="setup card">
      <h2>OCI Cloud Compass history viewer</h2>
      <p className="mute">Reads the files the scanner already writes to Object Storage. Nothing is stored or sent anywhere else.</p>
      <div className="sec">Option 1 · Bucket read-only links</div>
      <div className="row"><label>Findings bucket link</label><input value={fPar} onChange={(e) => setFPar(e.target.value)} placeholder="https://objectstorage…/p/…/n/…/b/cfgguard-findings/o/" /></div>
      <div className="row"><label>History bucket link</label><input value={hPar} onChange={(e) => setHPar(e.target.value)} placeholder="https://objectstorage…/p/…/n/…/b/cfgguard-history/o/" /></div>
      <div className="hint">Create each as a bucket-level pre-authenticated request, access type “Permit reads on all objects”, with short expiry. The page must be served from the same Object Storage host, otherwise the browser blocks the requests (see README).</div>
      <div className="row"><label>Days of findings to load</label><input type="number" min="1" max="365" value={days} onChange={(e) => setDays(+e.target.value || 14)} style={{ maxWidth: 90, flex: "none" }} /></div>
      <ActionButton className="btn" working="Loading buckets…" disabled={busy || (!fPar && !hPar)} onClick={fromPar}>Load from buckets</ActionButton>
      <div className="sec">Option 2 · A downloaded folder (works from your laptop)</div>
      <input type="file" webkitdirectory="" directory="" multiple onChange={(e) => setFiles([...e.target.files])} />
      <div className="hint">Download with: oci os object bulk-download -bn cfgguard-findings --prefix findings/ --download-dir data &amp;&amp; oci os object bulk-download -bn cfgguard-history --download-dir data. Then pick the “data” folder.</div>
      <p><ActionButton className="btn" working="Loading folder…" disabled={busy || !files.length} onClick={() => go(folderSource(files, "local folder"))}>Load folder ({files.length} files)</ActionButton>{" "}
        <ActionButton className="btn ghost" working="Loading demo…" disabled={busy} onClick={() => onLoad("demo", days)}>Try demo data</ActionButton></p>
      {progress && <div className="mute">{progress}</div>}
      {err && <div className="err">{err}</div>}
    </div>
  );
}

function AccountMenu({ email, tab }) {
  const menu = useRef(null);
  const dismiss = () => { if (menu.current) menu.current.open = false; };
  useDismissOutside(menu, dismiss);
  useEffect(dismiss, [tab]);
  const logout = new URL("/admin/logout", window.location.origin);
  logout.searchParams.set("postLogoutUrl", new URL("/viewer/signed-out", window.location.origin).href);
  return <details className="account-menu" ref={menu}>
    <summary aria-label="User account">
      <span className="account-person" aria-hidden="true" />
    </summary>
    <div className="account-popup">
      <span>{email || "Email unavailable"}</span>
      <a className="btn ghost" href={logout.href}>Log out</a>
    </div>
  </details>;
}

import {PrivilegedAccess} from "./PrivilegedAccess.jsx";
import AnomalyActivity from "./AnomalyActivity.jsx";
import SavedFilters, {CopySearchLink} from "./SavedFilters.jsx";
import {AuditDetails} from "./AnomalyActivity.jsx";
import {PortalAlerts} from "./PortalAlerts.jsx";

export default function App() {
  const reportJob = useAuditReportJob(adminApi);
  const [target,setTarget]=useState(()=>new URLSearchParams(location.hash.slice(1)));
  const [linked,setLinked]=useState(null);
  useEffect(()=>{const update=()=>setTarget(new URLSearchParams(location.hash.slice(1)));window.addEventListener("hashchange",update);return ()=>window.removeEventListener("hashchange",update);},[]);
  const [initialFindings] = useState(() => window.location.hash === "#findings" ? readFindingsPreference("view") : {});
  const [sm, setSm] = useState(null), [busy, setBusy] = useState(false), [err, setErr] = useState(""), [progress, setProgress] = useState("");
  const [tab, setTab] = useState(() => (target.has("filters") || ["#findings", "#risk-findings"].includes(window.location.hash)) ? "findings" : "overview"), [finding, setFinding] = useState(null), [resource, setResource] = useState(null), [label, setLabel] = useState("");
  const [change, setChange] = useState(null), [act, setAct] = useState(null), [q, setQ] = useState(initialFindings.q || ""), [sel, setSel] = useState(initialFindings.sel || {});
  const [lastSrc, setLastSrc] = useState(null), [live, setLive] = useState(false), [days, setDays] = useState(initialFindings.days ?? 7), [checking, setChecking] = useState(true);
  const [email, setEmail] = useState("");
  useEffect(()=>{
    if(!live)return;
    let active=true;
    const findingKey=target.get("finding"), profile=target.get("profile");
    const record=target.get("watch")||target.get("change")||target.get("detection")||target.get("alert");
    let request;
    if(target.has("filters"))setTab("findings");
    if(findingKey){setTab("findings");request=loadFindingByKey(findingKey).then(f=>{if(active)setFinding(f);});}
    else if(record){request=adminApi("GET","portal-alerts?record="+encodeURIComponent(record)).then(v=>{if(active){if(v.change)setChange(v.change);else setLinked(v);}});}
    else if(profile || target.has("access-event")){setTab("privileged");}
    else if(target.has("cost") && finopsTabEndpoint()){setTab("finops");}
    request?.catch(e=>{if(active)setLinked({error:e.message || "The linked record is unavailable."});});
    return ()=>{active=false;};
  },[live,target]);
  const [administrator,setAdministrator] = useState(false);
  const [fleetEnabled,setFleetEnabled] = useState(false);
  const inFleet = administrator && fleetEnabled && tab === "fleet";
  const [accessStatus,setAccessStatus]=useState("All");
  const [accessRefresh,setAccessRefresh]=useState(0);
  const [category, setCategory] = useState(initialFindings.category || "");
  const [activityType, setActivityType] = useState("all");
  const [findingView,setFindingView]=useState("OPEN");
  const [resourcesSuppressed,setResourcesSuppressed]=useState(false);
  const suppressedFindingsOnly=tab==="resources" ? resourcesSuppressed : findingView==="SUPPRESSED";
  const [fromOverview, setFromOverview] = useState(Boolean(initialFindings.fromOverview));
  const [findingFilters, setFindingFilters] = useState(() => readFindingsPreference("table").filters || {});
  const searchText = [q, findingFilters.sev, findingFilters.rule, findingFilters.res,
    findingFilters.type, findingFilters.region,
    sel.sev, sel.type, sel.region]
    .filter(Boolean).join(" ").trim();
  const searchCompartment = String(findingFilters.comp || sel.comp || "").trim();
  const requestedFindingSearch = tab === "findings" && !fromOverview && !suppressedFindingsOnly
    ? { q: searchText, compartment: searchCompartment, view: findingView, category } : undefined;
  const findingSearch = live && supportsFindingSearch() ? requestedFindingSearch : undefined;
  const searchKey = findingSearch ? JSON.stringify(findingSearch) : "";
  const lastSearch = useRef("");
  useEffect(() => {
    if (tab === "findings") saveFindingsPreference("view", { q, sel, days, category, fromOverview });
  }, [tab, q, sel, days, category, suppressedFindingsOnly, fromOverview]);
  const [suppressedResults, setSuppressedResults] = useState(null);
  const [suppressedLoadError, setSuppressedLoadError] = useState("");
  const [manualRefresh, setManualRefresh] = useState(0);
  const [changeOverrides, setChangeOverrides] = useState({});
  const [categoryRules, setCategoryRules] = useState([]);
  const [ignoreFields, setIgnoreFields] = useState([]);
  const [categoryIgnores, setCategoryIgnores] = useState({});
  const [ignoreTransitions, setIgnoreTransitions] = useState({});
  const [ignoredOnly, setIgnoredOnly] = useState(false);
  const savedIgnoreFields = useMemo(() => [...currentIgnoredFields([...ignoreFields, ...Object.values(categoryIgnores).flat()], ignoreTransitions)].sort(),
    [ignoreFields, categoryIgnores, ignoreTransitions]);
  const ignoredFieldSet = useMemo(() => new Set(savedIgnoreFields), [savedIgnoreFields]);
  const ignoreRevision = useRef(0);
  const inAdmin = administrator && tab === "admin";
  const inFinOps = tab === "finops";
  const inTimeline = tab === "timeline";
  const rangedTimeline = live && supportsIndexedHistory();
  const [timelineDraft, setTimelineDraft] = useState(() => {
    const now = Date.now();
    return { start: localInputTime(now + 60_000 - 7 * 86_400_000), end: localInputTime(now + 60_000) };
  });
  const timelineRange = timelineDraft;
  const [timelineRetry, setTimelineRetry] = useState(0);
  const [timelineResult, setTimelineResult] = useState(null);
  useEffect(() => {
    if (!inTimeline || !rangedTimeline) return;
    let current = true;
    setTimelineResult(null);
    const start = Date.parse(timelineRange.start), end = Date.parse(timelineRange.end);
    if (!Number.isFinite(start) || !Number.isFinite(end) || start >= end) {
      setTimelineResult({ range: timelineRange, error: "Start time must be earlier than end time." });
    } else {
      const publish = (part, rows, done, error) => {
        if (current) setTimelineResult(previous => ({...(previous?.range === timelineRange ? previous : {}),
          range: timelineRange, [part]: rows, [part + "Done"]: done,
          [part + "Error"]: error}));
      };
      const timer = setTimeout(() => loadTimelineWindow(start, end, () => current, publish), 250);
      return () => { current = false; clearTimeout(timer); };
    }
    return () => { current = false; };
  }, [inTimeline, rangedTimeline, timelineRange, timelineRetry]);
  // Live mode loads three independent parts, so a slow one never holds up the others.
  const [parts, setParts] = useState({ findings: null, changes: [], activity: []});
  const [overview, setOverview] = useState(null);
  const [overviewError, setOverviewError] = useState("");
  const [overviewRefresh, setOverviewRefresh] = useState(0);
  const [supp, setSupp] = useState({});
  const [countSelection, setCountSelection] = useState(false);
  const summaryOnly = tab === "overview" && !category && !sel.cis && !countSelection && !Object.keys(supp).length;
  useEffect(() => {
    if (!live || (tab !== "overview" && !(tab === "findings" && fromOverview))) return;
    let active = true;
    const controller = new AbortController();
    let pending = false;
    const refresh = () => {
      if (pending) return;
      pending = true;
      return loadOverviewSnapshot(summaryOnly, controller.signal).then((snapshot) => {
        if (active) { setOverview(snapshot); setOverviewError(""); }
      }).catch((error) => {
        if (active) setOverviewError(`Could not load the findings snapshot. ${error.message} Select Refresh to retry.`);
      }).finally(() => { pending = false; });
    };
    refresh();
    const timer = setInterval(refresh, 120000);
    return () => { active = false; controller.abort(); clearInterval(timer); };
  }, [live, tab, overviewRefresh, fromOverview, summaryOnly]);
  const liveRequests = useRef({});
  const loadingParts = useRef(new Set());
  const olderFindingsRequested = useRef(false);
  const olderHistoryRequested = useRef(new Set());
  const findingBackfill = useRef(null);
  const [trackers, setTrackers] = useState(null);
  const trackerRequest = useRef(0);
  const [status, setStatus] = useState({ findings: "idle", changes: "idle", activity: "idle" }), [prog, setProg] = useState({});
  const manualView=tab==="resources" && resourcesSuppressed ? "SUPPRESSED" : tab==="findings" && ["RESOLVED","SUPPRESSED"].includes(findingView) ? findingView : "";
  const [resourceFilters,setResourceFilters] = useState({});
  const exactId = live && tab === "resources" && supportsIndexedHistory()
    ? [q,resourceFilters.ocid || ""].map(s=>s.trim()).find(s=>/^ocid1\.[\w-]+\.[\w-]+\.[\w.-]*\.[\w-]+$/i.test(s)) : "";
  const [exactResult,setExactResult] = useState(null);
  const exactKey = JSON.stringify([exactId,days,manualRefresh]);
  const exact = exactResult?.key === exactKey ? exactResult : null;
  const exactBusy = !!exactId && (!exact || exact.pending.length > 0);
  const exactError = Object.entries(exact?.failures || {}).map(([section,reason])=>section+" — "+reason).join(" ");
  useEffect(()=>{
    if (!exactId) return;
    const controller = new AbortController();
    const timer = setTimeout(()=>loadExactResource(exactId,days,controller.signal,
      result=>setExactResult({key:exactKey,...result})),200);
    return ()=>{clearTimeout(timer);controller.abort();};
  },[exactKey]);
  const requestingSuppressed = live && Boolean(manualView) && !exactId;
  useEffect(() => {
    if (!requestingSuppressed) return;
    let current = true;
    setSuppressedResults(null);
    setSuppressedLoadError("");
    loadSuppressedFindings(days,manualView).then((rows) => { if (current) setSuppressedResults({ days, view:manualView, rows }); })
      .catch((e) => { if (current) setSuppressedLoadError(e.message); });
    return () => { current = false; };
  }, [manualView, requestingSuppressed, days, supp, manualRefresh]);
  const loaded = useMemo(() => new Date().toISOString(), [parts]);       // eslint-disable-line react-hooks/exhaustive-deps
  const m = useMemo(() => {
    if (!live) return sm;
    const source = exactId ? (exact?.parts || {changes:[],activity:[]}) : parts;
    const f = source.findings;
    const savedCategories = new Map(categoryRules.map((rule) => [rule.id, rule]));
    const loadedRows = new Map((f?.rows || []).map((row) => [row.key, row]));
    if (suppressedResults?.days === days && suppressedResults.view===manualView && requestingSuppressed) for (const row of suppressedResults.rows) {
      if (!loadedRows.has(row.key)) loadedRows.set(row.key, row);
    }
    const rows = [...loadedRows.values()].map((row) => {
      const configured = savedCategories.get(row.rule_id) || row;
      return { ...(row.key in supp ? manual(row, supp[row.key]) : row), tracker: trackers?.[row.resource_id],
        categories: labelsFor(configured),
        categories_provisional: configured.categories_provisional };
    });
    const changes = source.changes.map((change) => {
      const rules = (change.watch_matches || []).map(({ watch_id }) => savedCategories.get(watch_id) || f?.meta.rules?.[watch_id]).filter(Boolean);
      return { ...change, suppressed: changeOverrides[change.change_id] ?? change.suppressed,
        categories: parseCategories(rules.flatMap(labelsFor).join(",")) };
    });
    const activity = source.activity.map((row) => categorizeActivity(row, ignoredFieldSet));
    const visibleActivity = activity.filter((row) => !row.ignored);
    const model = finishModel(rows, changes.filter((c) => !c.suppressed), { ...(f ? f.meta : {}), loadedAt: loaded }, visibleActivity);
    model.suppressedChanges = changes.filter((c) => c.suppressed);
    model.ignoredActivity = activity.filter((row) => row.ignoredMatches.length > 0);
    for (const row of model.resources) {
      row.tracker = trackers?.[row.id];
      if (exactId && exact) {
        row.findingsIncomplete = exact.pending.includes("findings") || !!exact.failures.findings;
        row.changesIncomplete = exact.pending.includes("changes") || !!exact.failures.changes;
      }
    }
    return model;
  }, [live, sm, parts, exactId, exact, loaded, supp, trackers, categoryRules, ignoredFieldSet, changeOverrides, suppressedResults, requestingSuppressed, manualView, days]);
  const categories = useMemo(() => categoryOptions([
    ...(categoryRules.length ? categoryRules : Object.values(parts.findings?.meta.rules || {})),
    ...Object.values(overview?.rules || {}), ...(m?.findings || []),
  ]), [parts.findings?.meta.rules, m?.findings, categoryRules, overview?.rules]);
  const overviewModel = useMemo(() => {
    if (!overview) return null;
    if (overview.groups) return summaryOnly ? {
      findings: overview.groups, affected_resources: overview.affected_resources, changes: m.changes, activity: m.activity,
    } : null;
    const configured = new Map(categoryRules.map((rule) => [rule.id, rule]));
    const findings = overview.findings.filter((row) => {
      const current = row.key in supp ? manual(row, supp[row.key]) : row;
      const rule = configured.get(row.rule_id) || overview.rules[row.rule_id] || {};
      return !(["HRA-1.1","HRA-1.2","PA-1.1","PA-1.2"].includes(row.rule_id)) && current.status === "OPEN" && (!category || hasCategory({
        categories: labelsFor(rule),
      }, category));
    });
    if (!category) return { findings, changes: m.changes, activity: m.activity };
    const ids = new Set(findings.map((row) => row.resource_id));
    const changes = m.changes.filter((row) => ids.has(row.resource.id) || hasCategory(row, category));
    for (const row of changes) ids.add(row.resource.id);
    return { findings, changes, activity: m.activity.filter((row) => ids.has(row.resource?.id)) };
  }, [overview, category, categoryRules, m, supp, summaryOnly]);
  const shown = useMemo(() => {
    if (!category || !m) return m;
    const findings = m.findings.filter((row) => hasCategory(row, category));
    const ids = new Set(findings.map((row) => row.resource_id).filter(Boolean));
    const changes = m.changes.filter((row) => ids.has(row.resource.id) || hasCategory(row, category));
    for (const row of changes) ids.add(row.resource.id);
    const activity = m.activity.filter((row) => ids.has(row.resource?.id));
    const filtered = finishModel(findings, changes, {}, activity);
    filtered.suppressedChanges = (m.suppressedChanges || []).filter((row) => ids.has(row.resource.id) || hasCategory(row, category));
    filtered.ignoredActivity = (m.ignoredActivity || []).filter((row) => ids.has(row.resource?.id));
    for (const row of filtered.resources) row.tracker = trackers?.[row.id];
    return filtered;
  }, [category, m, trackers]);
  const loadTrackers = async () => {
    const request = ++trackerRequest.current;
    try {
      const data = await adminApi("GET", "resource-trackers");
      if (request === trackerRequest.current) setTrackers(data.items);
    } catch (e) {
      if (request === trackerRequest.current) { trackerRequest.current = 0; setErr(`Trackers: ${e.message}`); }
    }
  };
  const trackerChanged = (id, tracker) => {
    ++trackerRequest.current;
    setTrackers((current) => ({ ...current, [id]: tracker }));
  };
  const sourcesFor = page => page === "findings" ? ["findings"] : page === "resources" ? ["findings","changes","activity"] :
    ["overview","activity"].includes(page) || (page==="timeline" && !rangedTimeline) ? ["changes","activity"] : [];
  const loadLive = (d, { quiet = false, only, automatic = false, findingLimit, search } = {}) => {
    const names = (only || sourcesFor(tab)).filter((name) =>
      (!quiet || (!loadingParts.current.has(name) && (name !== "findings" || !findingBackfill.current))) &&
      (!automatic || name !== "findings" || !olderFindingsRequested.current));
    if (!names.length) return;
    if (!quiet) names.forEach((name) => olderHistoryRequested.current.delete(name));
    if (names.includes("findings") && !quiet) findingBackfill.current = null;
    if (names.includes("findings") && !automatic && !findingLimit) olderFindingsRequested.current = false;
    const requests = Object.fromEntries(names.map((name) => [name, (liveRequests.current[name] || 0) + 1]));
    Object.assign(liveRequests.current, requests);
    const current = (name) => liveRequests.current[name] === requests[name];
    names.forEach((name) => loadingParts.current.add(name));
    setErr(""); setLabel("Live"); setLastSrc({ src: "api", days: d });
    setStatus((s) => ({ ...s, ...Object.fromEntries(names.map((n) => [n, "loading"])) }));
    const revision = ignoreRevision.current;
    const data = streamApi(d, (name, value, info) => {
      if (name === "activity-settings") {
        if (current("activity") && ignoreRevision.current === revision) {
          setIgnoreFields(value.ignore_fields || []);
          setCategoryIgnores(value.categories || {});
          setIgnoreTransitions(value.transitions || {});
        }
        return;
      }
      if (!current(name)) return;
      if (value) setParts((p) => ({ ...p, [name]: value }));
      setStatus((s) => ({ ...s, [name]: info.state }));
      if (value) setProg((p) => ({ ...p, [name]: info }));
      if (info.state === "error") setErr(`${name}: ${info.error}`);
    }, { only: names, stream: !quiet, current, findingLimit, findingSearch: search });
    const tracking = names.includes("findings") && adminSettings()?.enabled &&
      (trackerRequest.current === 0 || automatic) ? loadTrackers() : undefined;
    const records = data.finally(() => {
      names.filter(current).forEach((name) => loadingParts.current.delete(name));
    });
    return Promise.all([records, tracking]);
  };
  const loadOlderFindings = useCallback((count) => {
    if (loadingParts.current.has("findings") || findingBackfill.current || !prog.findings?.loadMore) return;
    olderFindingsRequested.current = true;
    setErr("");
    const request = prog.findings.loadMore(count);
    findingBackfill.current = request;
    return request.finally(() => {
      if (findingBackfill.current === request) findingBackfill.current = null;
    });
  }, [prog.findings]);
  const onLoad = async (src, d, quiet = false) => {
    if (src === "api") return loadLive(d, { quiet });
    setBusy(true); setErr("");
    try {
      const model = src === "demo" ? sampleModel() : await loadAll(src, { days: d, onProgress: setProgress });
      if(src==="demo" && location.protocol==="file:" && ["#dependencies","#drill","#details"].includes(location.hash))
        model.resources.unshift(...demoResources());
      setSm(model); setLabel(src === "demo" ? "demo data" : src.label); setLastSrc({ src, days: d });
    } catch (e) { setErr(String(e.message || e)); } finally { setBusy(false); setProgress(""); }
  };
  // Served from the gateway? Then show the page at once and let each part fill in as it arrives.
  useEffect(() => {
    apiAvailable().then((ok) => {
      setLive(ok);
      if (!ok && location.protocol === "file:" && ["#dependencies","#drill","#details"].includes(location.hash)) {
        onLoad("demo", days);
        setTab("resources");
        setResource(demoResources().find(n=>n.id==="sub"));
      }
      const openFinOps = ok && finopsTabEndpoint() && (window.location.hash === "#finops" || target.has("cost"));
      if (openFinOps) {
        setTab("finops");
      }
      if (ok && adminSettings()?.enabled) {
        adminApi("GET", "whoami").then(account=>{
          const user=account.email || account.user || "";setEmail(user);setAdministrator(account.role === "administrator");
          setFleetEnabled(account.fleet === true);
          if (account.fleet && account.role === "administrator" && location.hash === "#fleet") setTab("fleet");
          if(!location.hash && user) {
            try {const start=localStorage.getItem("compass.defaultScreen."+user);
              if(["findings","resources","activity","timeline","finops","advisor","privileged","anomalies"].includes(start) && (start!=="finops"||finopsTabEndpoint())) {
                setTab(start);
                if (start === "resources" || start === "activity") loadLive(days, { only: sourcesFor(start) });
              }
            } catch {}
          }
        }).catch(()=>{});
      }
      if (ok) { setLabel("Live"); setLastSrc({src: "api", days}); }
      if (ok && !openFinOps && tab !== "overview") {
        const initialSearch = supportsFindingSearch() ? requestedFindingSearch : undefined;
        if (initialSearch) lastSearch.current = `${days}:${JSON.stringify(initialSearch)}`;
        loadLive(days, tab === "findings" ? { only: ["findings"], search: initialSearch } : undefined);
      }
      setChecking(false);
    });
  }, []);
  const overviewHistoryReady = Boolean(overview || overviewError);
  useEffect(() => {
    if (!live || tab !== "overview" || !overviewHistoryReady) return;
    const missing = ["changes", "activity"].filter(name => status[name] === "idle" && !loadingParts.current.has(name));
    if (missing.length) loadLive(days, {only: missing});
  }, [live, tab, overviewHistoryReady, status.changes, status.activity, days]);
  useEffect(() => {                                                  // findings every 2 minutes, the heavy parts every 10
    if (!live || !sourcesFor(tab).length) return undefined;
    if (exactId) {
      const refresh = setInterval(()=>setManualRefresh(n=>n+1),120000);
      return ()=>clearInterval(refresh);
    }
    const a = setInterval(() => {
      if (tab === "findings") {
        if (!fromOverview && !suppressedFindingsOnly && !olderFindingsRequested.current && !searchText && !searchCompartment) {
          loadLive(days, { quiet: true, only: ["findings"], automatic: true, search: findingSearch });
        }
      } else if (tab === "resources") {
        loadLive(days, { quiet: true, only: ["findings"], automatic: true });
      }
    }, 120000);
    const b = tab === "findings" ? undefined : setInterval(() => loadLive(days, {
      quiet: true, only: ["changes", "activity"].filter((name) => !olderHistoryRequested.current.has(name)),
    }), 600000);
    return () => { clearInterval(a); if (b) clearInterval(b); };
  }, [live, days, inAdmin, inFinOps, tab, exactId, searchKey, searchText, searchCompartment, fromOverview, suppressedFindingsOnly]);
  useEffect(() => {
    if (!live || tab !== "findings") return;
    const requestKey = searchKey ? `${days}:${searchKey}` : "";
    if (fromOverview || (suppressedFindingsOnly && canLoadFindingByKey()) || requestKey === lastSearch.current) return;
    const timer = setTimeout(() => {
      lastSearch.current = requestKey;
      loadLive(days, { only: ["findings"], search: searchKey ? JSON.parse(searchKey) : undefined });
    }, 350);
    return () => clearTimeout(timer);
  }, [live, tab, days, searchKey, fromOverview, suppressedFindingsOnly]);
  const browsingActivity = tab === "activity";
  const feedRows = useMemo(() => {
    if (!browsingActivity || !shown) return [];
    return activityFeed(ignoredOnly ? shown.ignoredActivity || [] : shown.activity,
      ignoredOnly ? shown.suppressedChanges || [] : shown.changes, activityType);
  }, [browsingActivity, shown, ignoredOnly, activityType]);
  const activityLoading = live && ((activityType !== "configuration" && status.activity === "loading") ||
    (activityType !== "events" && status.changes === "loading"));
  if (checking) return <main><Loading variant="overview" what="Connecting…" /></main>;
  if (!m) return <main><Setup onLoad={onLoad} busy={busy} err={err} progress={progress} /></main>;
  const matches = (f, s, except) => (!s.cis || overview?.cis_scan?.outcomes?.[f.rule_id] === s.cis) && DIMS.every((d) => d.key === except || !s[d.key] || d.get(f) === s[d.key]);
  const anySel = Object.values(sel).some(Boolean);
  const snapshotFindings = live && tab === "findings" && fromOverview && canLoadFindingByKey();
  const searchTransition = status.findings !== "error" && tab === "findings" && !suppressedFindingsOnly && !snapshotFindings && Boolean(searchKey || parts.findings?.meta.findingSearch) &&
    (parts.findings?.meta.days !== days || (parts.findings?.meta.findingSearch ? JSON.stringify(parts.findings.meta.findingSearch) : "") !== searchKey);
  const findingsRows = snapshotFindings ? (overviewModel?.findings || []).map((f) => ({ ...f, snapshot: true, tracker: trackers?.[f.resource_id] })) : shown.findings;
  const scopedFindings = (tab === "findings" || tab === "resources" ? findingsRows : []).filter((f) =>
    (tab==="findings" ? f.status===findingView : (f.status==="SUPPRESSED")===resourcesSuppressed) &&
    (!anySel || matches(f, sel)));
  const scopedIds = tab === "resources" && anySel ? new Set(scopedFindings.map((f) => f.resource_id)) : null;
  const suppressedIds = tab === "resources" && suppressedFindingsOnly ? new Set(scopedFindings.map((f) => f.resource_id)) : null;
  const scopedResources = (tab === "resources" ? shown.resources : []).filter((r) => suppressedFindingsOnly ? suppressedIds.has(r.id) :
    scopedIds ? scopedIds.has(r.id) : (!r.findings.length || r.findings.some((f) => f.status !== "SUPPRESSED")))
    .map((r) => ({ ...r, findings: r.findings.filter((f) => (f.status === "SUPPRESSED") === suppressedFindingsOnly),
      ...(suppressedFindingsOnly ? { worst: r.findings.filter((f) => f.status === "SUPPRESSED").reduce((worst, f) => Math.max(worst, SEV[f.severity] ?? 0), -1) } : {}) }));
  const resourceForDrawer = resource && (tab === "resources"
    ? scopedResources.find((row) => row.id === resource.id)
    : m.resources.find((row) => row.id === resource.id)) || resource;
  const manualOnly = tab==="findings" && suppressedFindingsOnly && canLoadFindingByKey();
  const waitingForManual = requestingSuppressed && !suppressedResults && !suppressedLoadError;
  const findingsLoading = (!manualOnly && status.findings === "loading") ||
    ((manualOnly || !findingSearch) && waitingForManual);
  const moreFindings = live && !snapshotFindings && !suppressedFindingsOnly && Boolean(prog.findings?.more);
  const filteringScope = Boolean(category || anySel);
  const closeAll = () => { setFinding(null); setResource(null); setChange(null); setAct(null); };
  const changeFindingStatus = value => {
    closeAll();
    setFromOverview(false);
    setFindingView(value);
  };
  const toggleChangeSuppression = async (entry) => {
    setErr("");
    try {
      const result = await adminApi("POST", "change-suppressions", { change_id: entry.change_id, suppressed: !entry.suppressed });
      setChangeOverrides((previous) => ({ ...previous, [entry.change_id]: result.suppressed }));
      setChange(null);
    } catch (e) { setErr(e.message); }
  };
  const saveActivityFields = async (fields, selected) => {
    setErr("");
    try {
      const result = await adminApi("PUT", "activity-ignores", { scope: "all", paths: fields, fields: [...selected] });
      ignoreRevision.current++;
      setCategoryIgnores(result.fields);
      setIgnoreTransitions(result.transitions || {});
      return true;
    } catch (e) { setErr(e.message); return false; }
  };
  const originalActivity = act && (parts.activity.find((row) => row.event_id === act.event_id) || act);
  const drawerActivity = originalActivity && categorizeActivity(originalActivity, ignoredFieldSet);
  const linkedActivityChange = act?.linkedChangeId && [...m.changes, ...(m.suppressedChanges || [])]
    .find((row) => row.change_id === act.linkedChangeId);
  const openFeedRow = (row) => {
    closeAll();
    if (row.event) setAct({ ...row.event, linkedChangeId: row.change?.change_id });
    else setChange(row.change);
  };
  const openResourceById = (id) => {
    const existing = m.resources.find(r => r.id === id);
    if (existing) { closeAll(); setResource(existing); return; }
    if (live && supportsIndexedHistory() && id?.startsWith("ocid1.")) {
      setSel({}); setCategory(""); setResourcesSuppressed(false); setQ(id);
      selectTab("resources", true);
    }
  };
  const tabs = [["overview", "Overview"], ["findings", "Findings"], ["resources", "Resources"], ["activity", "Activity"], ["timeline", "Timeline"]];
  if (live && finopsTabEndpoint()) tabs.push(["finops", "FinOps"]);
  if (live && adminSettings()?.enabled) tabs.push(["advisor","Cloud Advisor"],["privileged","Privileged Access"],["anomalies","Anomaly Activity"],["investigations","Investigations"]);
  if (administrator) tabs.push(["admin","Admin"]);
  if (administrator && fleetEnabled) tabs.push(["fleet","Fleet"]);
  const selectTab = (next, exactResource = false) => {
    if (next !== "overview") setCountSelection(false);
    closeAll(); setLinked(null);
    if([...target.keys()].some(k=>["filters","finding","profile","detection","access-event","cost","alert","watch","change"].includes(k))){
      history.replaceState(null,"",location.pathname+location.search);setTarget(new URLSearchParams());
    }
    const anchor = ["finops", "findings"].includes(next) ? `#${next}` : "";
    if (anchor || ["#finops", "#findings", "#risk-findings"].includes(window.location.hash)) {
      window.history.replaceState(null, "", window.location.pathname + window.location.search + anchor);
    }
    if (live && !exactResource && ["overview", "findings", "resources", "activity", "timeline"].includes(next)) {
      const needed = sourcesFor(next).filter(name=>!(next==="findings" && supportsFindingSearch() && name==="findings")).filter((name) =>
        ((name === "findings" && (lastSearch.current || parts.findings?.meta.findingSearch)) ||
        (!loadingParts.current.has(name) && (name === "findings" ? !parts.findings || parts.findings.meta.days !== days :
          !prog[name] || status[name] === "idle"))));
      if (needed.length) loadLive(days, { only: needed, search: next==="findings" ? findingSearch : undefined });
      if(next!=="findings") lastSearch.current = "";
    }
    if (live) {
      for (const name of ["findings","changes","activity"]) {
        if (sourcesFor(next).includes(name) || !loadingParts.current.delete(name)) continue;
        liveRequests.current[name] += 1;
        setStatus(previous=>({...previous,[name]:"idle"}));
      }
    }
    setTab(next);
  };
  const refreshFindings = () => {
    if (!live) return onLoad(lastSrc.src, lastSrc.days);
    if (requestingSuppressed) setManualRefresh(n => n + 1);
    if (manualOnly) return;
    return loadLive(days, { quiet: true, only: ["findings"], findingLimit: findingSearch ? undefined : prog.findings?.loaded, search: findingSearch });
  };
  const openOverviewResults = (next) => {
    if (next === "findings") setFromOverview(live && canLoadFindingByKey());
    setFindingView("OPEN");setResourcesSuppressed(false);
    selectTab(next);
  };
  const savedView=email && {key:"compass.savedViews."+JSON.stringify([email,tab]), shared:tab==="findings" ? target.get("filters") : null, values:{q,sel,days,category,findingView,resourcesSuppressed,activityType,ignoredOnly},
    apply:v=>{setQ(v.q||"");setSel(v.sel||{});setCategory(v.category||"");setDays(v.days??7);setFromOverview(false);
      if(tab==="findings")setFindingView(v.findingView||"OPEN");
      if(tab==="resources")setResourcesSuppressed(Boolean(v.resourcesSuppressed));
      if(tab==="activity"){setActivityType(v.activityType||"all");setIgnoredOnly(Boolean(v.ignoredOnly));}}};
  const historyStreams = tab === "activity" && activityType !== "all" ?
    [activityType === "configuration" ? "changes" : "activity"] : ["changes", "activity"];
  const historyButtons = live && ["activity", "resources"].includes(tab) && historyStreams.some(name => prog[name]?.loadMore) && historyStreams.map(name =>
        prog[name]?.loadMore && <ActionButton className="btn ghost" key={name} working="Loading…"
          onClick={() => {
            olderHistoryRequested.current.add(name);
            return prog[name].loadMore();
          }}>Load older {name === "activity" ? "events" : "changes"} ({prog[name].loaded} loaded)</ActionButton>);
  const searchFilters = q.trim() ? [{label:"Search", value:q, clear:()=>setQ("")}] : [];
  const tableFilters = [
    ...searchFilters,
    ...(category ? [{label: "Category", value: categories.find(c => categoryKey(c) === category) || category, clear: () => setCategory("")}] : []),
    ...(sel.cis ? [{label:"CIS",value:sel.cis,clear:()=>setSel(s=>({...s,cis:null}))}] : []),
    ...DIMS.filter(d => sel[d.key] && tab !== "activity").map(d => ({label: d.filter || "Severity", value: sel[d.key],
      clear: () => setSel(prev => ({...prev, [d.key]: null}))})),
    ...(suppressedFindingsOnly && ["findings","resources"].includes(tab) ? [{label: "View", value: "Suppressed", clear: () => tab==="resources"?setResourcesSuppressed(false):setFindingView("OPEN")}] : []),
    ...(tab === "activity" && ignoredOnly ? [{label: "View", value: "Suppressed", clear: () => setIgnoredOnly(false)}] : []),
    ...(tab === "activity" && activityType !== "all" ? [{label: "Type", value: activityType, clear: () => setActivityType("all")}] : []),
  ];
  const timelineData = timelineResult?.range === timelineRange ? timelineResult : null;
  const timelineActivity = rangedTimeline ? (timelineData?.activity || []).map(row => categorizeActivity(row, ignoredFieldSet)) : m.activity;
  const timelineChanges = rangedTimeline ? (timelineData?.changes || []).map(change => ({
    ...change, suppressed: changeOverrides[change.change_id] ?? change.suppressed,
  })) : m.changes;
  const timelineDateControls = rangedTimeline && <div className="timeline-dates">
    <label>Start time <input type="datetime-local" required value={timelineDraft.start}
      onChange={(e) => setTimelineDraft({ ...timelineDraft, start: e.target.value })} /></label>
    <label>End time <input type="datetime-local" required value={timelineDraft.end}
      onChange={(e) => setTimelineDraft({ ...timelineDraft, end: e.target.value })} /></label>
    {(timelineData?.activityError || timelineData?.changesError) && <button className="btn" onClick={() => setTimelineRetry(n => n+1)}>Retry</button>}
    <span className="mute">Local time</span>
    {[timelineData?.error, timelineData?.changesError, timelineData?.activityError].filter(Boolean).map((error,i) => <p key={i} className="err" role="alert">{error}</p>)}
  </div>;
  return (<>
    {linked?.activity && <ActivityDrawer a={linked.activity} onClose={()=>setLinked(null)}
      openResource={id=>{setLinked(null);openResourceById(id);}} />}
    {linked && !linked.activity && <Drawer wide dismissOutside onClose={()=>setLinked(null)}>
      {linked.detection ? <AuditDetails item={linked.detection} api={adminApi}/> : <>
      <h2>{linked.alert?.title||linked.event?.name||"Alert details"}</h2>
      {linked.error && <p role="alert">{linked.error}</p>}
      {linked.alert && <><p>{linked.alert.message}</p><p>{fmt(linked.alert.event_time)}</p><small>
        {linked.alert.title === "Privileged access warning" ? "The exact Audit event and field changes are unavailable." : "This older alert retained its summary only."}</small></>}
      {linked.event && <pre className="def"><OcidText value={JSON.stringify(linked.event,null,2)} /></pre>}</>}
    </Drawer>}
    {live && !["finding","profile","detection","access-event","cost","alert","watch","change"].some(k=>target.has(k)) && adminSettings()?.enabled && email && <PortalAlerts key={email} api={adminApi} user={email}
      onReviewFinOps={finopsTabEndpoint() ? () => selectTab("finops") : undefined}/>}
    <header>
      <h1 className="brand-title"><button type="button" onClick={() => selectTab("overview")} aria-label="OCI Cloud Compass home"><span className="brand-symbol"><img src={oracleLogo} alt="" /></span><span>OCI Cloud Compass</span></button></h1>
      <nav>{tabs.map(([k, v]) => <button key={k} className={[(tab === k ? "on" : ""),live && !inAdmin && status[k] === "loading" ? "table-nav-loading" : ""].join(" ")} onClick={() => selectTab(k)}>{v}</button>)}</nav>
      {!inAdmin && !inFinOps && !inFleet && <>
      {["findings","resources","activity","privileged","anomalies","advisor"].includes(tab) && <input className="gsearch" type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search everything: rule, resource, compartment, user, message…" />}
      <small>{label} · {fmt(m.loadedAt)}</small>
      {live && adminSettings() && !adminSettings().enabled && adminSettings().url && <a className="btn ghost" href={adminSettings().url}>Admin sign-in</a>}
      {live && (["findings","resources","activity"].includes(tab) || (inTimeline && !rangedTimeline)) && <select value={snapshotFindings ? "overview" : days}
        aria-label="History window"
        onChange={(e) => {
          const value = +e.target.value;
          closeAll();
          setFromOverview(false);
          setDays(value);
          if (!findingSearch) {
            loadLive(value, { only: sourcesFor(tab) });
          }
        }}>
        {snapshotFindings && <option value="overview" disabled>Open findings from Overview</option>}
        {[1, 3, 7, 14, 30, 90].map((n) => <option key={n} value={n}>last {n} day{n > 1 ? "s" : ""}</option>)}
        <option value={0}>All retained history</option>
      </select>}
      {lastSrc && lastSrc.src !== "demo" && <ActionButton className="btn ghost" working="Refreshing…" disabled={busy} onClick={() => {
        if (!live) return onLoad(lastSrc.src, lastSrc.days);
        if (snapshotFindings) { setOverviewRefresh((current) => current + 1); return; }
        if (tab === "advisor" || tab === "privileged" || tab === "anomalies" || tab === "investigations") {setAccessRefresh(n=>n+1);return;}
        if (exactId) {setManualRefresh(n=>n+1);return;}
        if (tab === "findings") return refreshFindings();
        if (tab === "overview") setOverviewRefresh((current) => current + 1);
        return loadLive(days, { quiet: true });
      }}>Refresh</ActionButton>}
      {!live && <button className="btn ghost" onClick={() => setSm(null)}>Change source</button>}
      </>}
      {live && adminSettings()?.enabled && <AccountMenu email={email} tab={tab} />}
    </header>
    {inFleet ? <Fleet api={adminApi} Drawer={Drawer}/> : tab==="advisor" ? <main><CloudAdvisor key={accessRefresh} api={adminApi} Drawer={Drawer} Table={DataTable} savedView={savedView} search={q}
      ResourceTimeline={ResourceTimeline} indexed={supportsIndexedHistory()} changeOverrides={changeOverrides} onActivity={setAct}
      onChange={setChange} onResource={openResourceById} trackers={trackers} onTrackerChanged={trackerChanged}/></main> : tab==="privileged" ? <main><PrivilegedAccess ResourceTimeline={ResourceTimeline} changeOverrides={changeOverrides} searchFilters={searchFilters} savedView={savedView} linkedId={target.get("profile") || (target.has("access-event") ? "audit-"+target.get("access-event").split("/").pop() : "")} initialStatus={accessStatus} key={accessRefresh} api={adminApi} Table={DataTable} Drawer={Drawer} search={q} onClearSearch={()=>setQ("")}/></main>
      : tab==="investigations" && live && adminSettings()?.enabled ? <main><Intelligence key={accessRefresh} api={adminApi} admin={administrator} search={q} openResource={openResourceById}/></main>
      : tab==="anomalies" ? <main><AnomalyActivity searchFilters={searchFilters} savedView={savedView} key={accessRefresh} api={adminApi} Table={DataTable} Drawer={Drawer} search={q}/></main>
      : inFinOps ? <main><FinOps savedKey={target.has("cost")?null:savedView?.key} endpoint={finopsTabEndpoint()} /></main> : <main className={inTimeline ? "timeline-main" : undefined}>
      {tab !== "timeline" && <div className="category-bar"><label>Category <select aria-label="Category" value={category} onChange={(e) => { closeAll(); setCategory(e.target.value); }}>
        <option value="">All categories</option>{categories.map((item) => <option value={categoryKey(item)} key={categoryKey(item)}>{item}</option>)}
      </select></label>
      {browsingActivity && <label>Type <select aria-label="Activity type" value={activityType}
        onChange={(e) => { closeAll(); setActivityType(e.target.value); }}>
        <option value="all">All activity</option><option value="configuration">Configuration changes</option><option value="events">Activity events</option>
      </select></label>}
      {tab==="findings" && <div className="view-toggle" role="group" aria-label="Findings view">{FINDING_STATUS_OPTIONS.map(([value,label])=><button key={value} type="button" aria-pressed={findingView===value} onClick={()=>changeFindingStatus(value)}>{label}</button>)}</div>}
      {tab==="resources" && <ViewToggle label="Resources view" alternate="Suppressed" active={resourcesSuppressed} onChange={value=>{closeAll();setResourcesSuppressed(value);}}/>}
      {live && browsingActivity && <ViewToggle label="Activity view" alternate="Suppressed" active={ignoredOnly} onChange={(value) => { closeAll(); setIgnoredOnly(value); }} />}
      {category && browsingActivity && <span className="mute">Showing records linked to matching findings or change rules in the loaded history.</span>}
      {live && tab === "activity" && adminSettings()?.enabled && <ManageSuppressedFields fields={savedIgnoreFields} onSave={saveActivityFields} />}
      </div>}
      {!inAdmin && err && <div className="err">{err}</div>}
      {requestingSuppressed && suppressedLoadError && <div className="err">{suppressedLoadError}</div>}

      <AuditReportStatus job={reportJob} showProgress={!inAdmin} />
      {inAdmin && <Admin Badge={Badge} Drawer={Drawer} category={category} categoryLabel={categories.find((item) => categoryKey(item) === category)} onCategoryRules={setCategoryRules} reportJob={reportJob} />}
      {tab === "overview" && <>
        {live && overviewError && <div className="err">{overviewError}</div>}
        {live && !overviewModel && !overviewError && <Loading variant="overview" what="Loading findings snapshot…" />}
        {(!live || overviewModel) && <OverviewTab snapshotAt={overview?.built_at} onCountSelection={()=>setCountSelection(true)} onAccess={live && adminSettings()?.enabled ? status=>{setAccessStatus(status);setQ("");selectTab("privileged");} : null} cisScan={overview?.cis_scan} m={live ? overviewModel : shown} sel={sel} setSel={setSel} matches={matches} go={openOverviewResults} />}
        {live && adminSettings()?.enabled && <Intelligence key={overviewRefresh} api={adminApi} admin={administrator} overview openResource={openResourceById}/>}
      </>}
      
      
      {snapshotFindings && <div className="scope">
        <span className="mute">Open findings from Overview · All retained history</span>
        <button className="btn ghost" onClick={() => { closeAll(); setFromOverview(false); }}>Use findings history window</button>
      </div>}
      {snapshotFindings && overviewError && <div className="err">{overviewError}</div>}
      {tab === "findings" && <>
        <DataTable savedView={savedView} extraFilters={tableFilters} key="findings" findingStatus={{value:findingView,onChange:changeFindingStatus}} onBulk={adminSettings()?.enabled && findingView==="OPEN" ? items=>setSupp(s=>({...s,...items})) : undefined} exportName="Findings" rows={scopedFindings} cols={FINDING_COLS} q={q} rowText={findingText} onRow={setFinding} defaultSort={{ key: "sev", dir: -1 }} loading={snapshotFindings ? !overviewModel && !overviewError : live && (findingsLoading || searchTransition)} scope={`${category}:${days}:${findingView}:${snapshotFindings}:${searchKey}`} scoped={filteringScope} historyError={!snapshotFindings && (status.findings === "error" || Boolean(requestingSuppressed && suppressedLoadError))} more={!searchTransition && moreFindings} onMore={loadOlderFindings} onFilters={setFindingFilters} empty={`No ${findingView.toLowerCase()} findings match.`} findingsPaging />
      </>}
      {exactId && exactError && <p role="alert">Resource search is incomplete. {exactError} <button className="btn ghost" onClick={()=>setManualRefresh(n=>n+1)}>Retry</button></p>}
      {tab === "resources" && <DataTable onFilters={setResourceFilters} savedView={savedView} extraFilters={tableFilters}
        key="resources" resourceSearch exportName="Resources" exportHistory={live && !exactId ? {loading: ["changes","activity"].some(k => status[k] === "loading"), error: ["changes","activity"].some(k => status[k] === "error"), loadMore: prog.changes?.loadMore || prog.activity?.loadMore} : null}
        historyButtons={!exactId && historyButtons} rows={scopedResources} cols={RESOURCE_COLS} q={q} rowText={(r) => r.id}
        onRow={(r) => { closeAll(); setResource(r); }} defaultSort={{ key: "worst", dir: -1 }}
        loading={exactId ? exactBusy : live && findingsLoading} scope={`${category}:${days}:${suppressedFindingsOnly}`} scoped={filteringScope}
        historyError={exactId ? !!exactError : status.findings === "error" || Boolean(requestingSuppressed && suppressedLoadError)}
        more={!exactId && moreFindings} onMore={loadOlderFindings}
        empty={exactId && exactError ? "Resource search is incomplete." : suppressedFindingsOnly ? "No resources with suppressed findings match." : "No resources match."} />}
      
      {browsingActivity && <>
        
        <DataTable savedView={savedView} extraFilters={tableFilters} historyButtons={historyButtons} rows={feedRows} cols={ACTIVITY_COLS} q={q} rowText={feedSearchText} onRow={openFeedRow}
          defaultSort={{ key: "when", dir: -1 }} loading={activityLoading}
          scope={`${category}:${days}:${ignoredOnly}:${activityType}`}
          empty={ignoredOnly ? "No suppressed records match." : "No activity or configuration changes match."} />
      </>}
      {tab === "timeline" && <TimelineBrowser savedRange={timelineDraft} onRange={setTimelineDraft} savedKey={savedView?.key} dateControls={timelineDateControls} inventory={m.resources}
        active={timelineActivity.filter(row => !row.ignored)}
        suppressed={rangedTimeline ? timelineActivity.filter(row => row.ignoredMatches.length > 0) : m.ignoredActivity || []}
        changes={timelineChanges.filter(change => !change.suppressed)}
        suppressedChanges={rangedTimeline ? timelineChanges.filter(change => change.suppressed) : m.suppressedChanges || []}
        historyDays={rangedTimeline ? 0 : live ? days : 0}
        activityLoading={rangedTimeline ? !timelineData?.activityDone && !timelineData?.error : live && status.activity === "loading"}
        changesLoading={rangedTimeline ? !timelineData?.changesDone && !timelineData?.error : live && status.changes === "loading"}
        showEvent={(event, events, onSelect, onClose, openCompartment) => {
          const openResource = m.resources.some((row) => row.id === event.resource?.id) ? (id) => { onClose(); openResourceById(id); } : null;
          if (event.configuration_change) {
            const change = event.configuration_change;
            return <ActivityTimeline event={event} events={events} onSelect={onSelect} onCompartment={openCompartment} onResource={openResource}
              configurationEvidence={<>
                {firstSeenByScan(change) && change.resource_created_at && <p className="mute">Created in OCI at {fmt(change.resource_created_at)}.</p>}
                {live && adminSettings()?.enabled && <Intelligence key={change.change_id} api={adminApi} admin={administrator} change={change}/>}
                <ChangeValues change={change} />
              </>} />;
          }
          const original = (rangedTimeline ? timelineData?.activity || [] : parts.activity).find((row) => row.event_id === event.event_id) || event;
          const selected = { ...categorizeActivity(original, ignoredFieldSet), linked_configuration: event.linked_configuration };
          return <TimelineView canInvestigate={administrator} a={selected} original={original} events={events} onSelect={onSelect} openCompartment={openCompartment}
            ignored={new Set(selected.ignoredMatches)} changes={timelineChanges} categoryIgnores={savedIgnoreFields}
            onSaveIgnores={live && adminSettings()?.enabled ? saveActivityFields : null} openResource={openResource} />;
        }} />}
    </main>}
    {busy && <div className="overlay"><div className="card loadbox"><Pending size={26}>{progress || "Loading data…"}</Pending></div></div>}
    {finding && <FindingDrawer key={finding.key} initialAction={finding.initialAction} f={{ ...(m.findings.find((row) => row.key === finding.key) || finding), tracker: trackers?.[finding.resource_id] }} onClose={() => setFinding(null)} showScanEvidence={live && adminSettings()?.enabled} showScanTimeline={live && adminSettings()?.enabled && canLoadFindingByKey()}
      onChanged={(k, item) => { setSupp((x) => ({ ...x, [k]: item })); setFinding((cur) => (cur && cur.key === k ? manual(cur, item) : cur)); }}
      onTrackerChanged={trackers && trackerChanged} onRefresh={refreshFindings} />}
    {resource && <ResourceDrawer key={resource.id} r={resourceForDrawer} resources={m.resources} trackers={trackers}
      demo={lastSrc?.src==="demo"} allowMap={administrator||Boolean(lastSrc?.src==="demo"&&resourceForDrawer.uses)} onClose={() => setResource(null)}
      loadHistory={live && supportsIndexedHistory()} changeOverrides={changeOverrides}
      openFinding={(f, initialAction) => { setResource(null); setFinding({ ...f, initialAction }); }} onTrackerChanged={trackers && trackerChanged} />}
    {change && <ChangeDrawer c={change} onClose={() => setChange(null)} openResource={openResourceById} onSuppress={live && adminSettings()?.enabled ? toggleChangeSuppression : null} />}
    {drawerActivity && <ActivityDrawer a={drawerActivity} original={originalActivity} openResource={openResourceById} linkedChange={linkedActivityChange}
      onSuppressChange={live && adminSettings()?.enabled ? toggleChangeSuppression : null}
      ignored={new Set(drawerActivity.ignoredMatches)} changes={m.changes} categoryIgnores={savedIgnoreFields}
      onSaveIgnores={live && adminSettings()?.enabled ? saveActivityFields : null} onClose={() => setAct(null)} />}
  </>);
}
