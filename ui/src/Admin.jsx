import ResizableTable from "./ResizableTable.jsx";
import { FunctionTemplateSteps, FunctionTemplatePermissions } from "./FunctionTemplateGuide.jsx";
import { sentence } from "./ruleText.js";
import { Fragment, createContext, useContext, useEffect, useId, useMemo, useRef, useState } from "react";
import ActionButton, { Pending } from "./ActionButton.jsx";
import { AuditCoverage, NotificationSample, RuleTest } from "./Operations.jsx";
import AuditReport from "./AuditReport.jsx";
import Health from "./Health.jsx";
import { reproduction } from "./reproduction.js";
import { accessProblem } from "./health.js";
import { AdvisoryRules, advisoryRules } from "./CloudAdvisor.jsx";
import ResourceOcid, { OcidText } from "./ResourceOcid.jsx";
import { hasCategory, parseCategories } from "./categories.js";

// The gateway runs the sign-in and keeps a session cookie, so calls are plain same-origin requests.
// An expired session makes the gateway answer with a redirect to the login page, which fetch reports as
// an opaque redirect (or a network error); the screen then asks the user to reload to sign in again.
export async function adminApi(method, route, body, signal) {
  let r;
  try {
    const base = new URL(window.location.href);
    if (/\/(admin|viewer)$/.test(base.pathname)) base.pathname += "/";
    r = await fetch(new URL(`api/admin/${route}`, base).toString(), { method, signal, redirect: "manual", credentials: "same-origin",
      headers: body ? { "Content-Type": "application/json", "X-Compass-Request": "json" } : {}, body: body ? JSON.stringify(body) : undefined });
  } catch { throw new Error("Could not reach Compass. Check your connection and try again."); }
  if (r.type === "opaqueredirect" || r.status === 401 || r.status === 302) { const e = new Error("Your session has expired."); e.status = 401; throw e; }
  if (r.ok && r.headers.get("Content-Type")?.includes("text/html")) {
    throw Object.assign(new Error("Sign in again to load Compass data."), {status: 401});
  }
  const j = await r.json().catch(() => {
    if (r.ok) throw new Error("Compass returned an unreadable response. Refresh and try again.");
    return {};
  });
  if (r.status === 405) throw Object.assign(new Error(`The gateway does not accept ${method} for ${route}. Ask the Compass administrator to check the API Gateway route.`), { status: 405 });
  if (r.status === 403 && !j.error) j.error = "This action requires membership in the Compass administrators group.";
  if (!r.ok) { const e = new Error(j.error || (j.errors || []).join("; ") || (r.status >= 500 ? `The gateway returned HTTP ${r.status} without a reason: the Admin function failed before it could answer. Look at its log in the OCI Console (Logging, cfgguard-invoke).` : `HTTP ${r.status}`)); e.status = r.status; e.errors = j.errors; throw e; }
  return j;
}

export const UI = createContext(null);
const useUI = () => useContext(UI);

// ---------------------------------------------------------------- helpers
const SEVS = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
const DEFAULT_FILTERS = { query: "", severity: "", enabled: "" };
function filterRules(items, { query, severity, enabled, category }) {
  const term = query.trim().toLowerCase();
  return items.filter((item) => {
    const rule = item.r || item.w;
    const level = rule.severity || (item.w ? "MEDIUM" : "");
    const state = rule.enabled === false ? "off" : "on";
    return (!severity || level === severity) && (!enabled || state === enabled) && hasCategory(rule, category) &&
      (!term || [rule.id, rule.name, rule.description, rule.plugin, ...(rule.resource_types || [rule.resource_type])]
        .some((value) => String(value || "").toLowerCase().includes(term)));
  }).sort((a, b) => a.id.localeCompare(b.id, undefined, { numeric: true }));
}
const clone = (o) => JSON.parse(JSON.stringify(o));
const stable = (o) => JSON.stringify(o, (_k, v) => (v && typeof v === "object" && !Array.isArray(v) ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, v[k]])) : v));
const nice = (t) => (t || "").replace(/_/g, " ");
const ruleSummary = (r) => {
  if (r.plugin) return `Runs your function "${r.plugin}"${(r.resource_types || [r.resource_type]).filter(Boolean).length ? ` on ${(r.resource_types || [r.resource_type]).filter(Boolean).map(nice).join(", ")}` : ""}`;
  const t = (r.resource_types || [r.resource_type]).filter(Boolean).map(nice).join(", ");
  if (r.violation_when) return `Flags ${t} when ${sentence(r.violation_when)}`;
  if (r.compliant_when) return `Flags ${t} unless ${sentence(r.compliant_when)}`;
  return `Flags every ${t} in scope`;
};
// ---- change alerts
const EVENTS = [["created", "A resource is created"], ["deleted", "A resource is deleted"], ["changed", "A setting on a resource changes"]];
const evOut = (e) => { const o = []; if (e.created) o.push("created"); if (e.deleted) o.push("deleted"); if (e.changed) o.push("added", "removed", "changed"); return o; };
function watchSentence(w) {
  if (w.audit_event_name) return `the Audit log records ${w.audit_event_name}`;
  if ((w.audit_events || []).length) return `the Audit log records ${w.audit_events.map((e) => e.split(".").pop()).join(", ")}`;
  const t = (w.resource_types || []).map(nice).join(" / ") || "tracked resource", ops = w.operations || [], path = (w.paths || [])[0];
  const cond = w.when ? ` where ${sentence(w.when)}` : "";
  if (!path && !(w.paths || []).length && ops.length) {
    const parts = [];
    if (ops.includes("created")) parts.push("is created");
    if (ops.includes("deleted")) parts.push("is deleted");
    if (ops.some((o) => ["added", "removed", "changed"].includes(o))) parts.push("has a setting changed");
    return `a ${t} ${parts.join(" or ")}${cond}`;
  }
  if (ops.length === 1) {
    const o = ops[0], p = path ? path.replace("[]", "") : "";
    if (o === "created") return `a ${t} is created${cond}`;
    if (o === "deleted") return `a ${t} is deleted${cond}`;
    if (o === "added") return `an item is added to ${p || "a list"} on a ${t}${cond}`;
    if (o === "removed") return `an item is removed from ${p || "a list"} on a ${t}${cond}`;
    if (o === "changed") return `${p || "a setting"} changes on a ${t}${cond}`;
  }
  return `${ops.length ? ops.join(" / ") : "anything changes"} on a ${t}${(w.paths || []).length ? ` (${w.paths.join(", ")})` : ""}${cond}`;
}
const isEventWatch = (w, evTypes = []) => (w.audit_events || []).length > 0 || ((w.resource_types || []).length > 0 && w.resource_types.every((t) => evTypes.includes(t)));
const WATCH_KEYS = ["id", "name", "description", "enabled", "severity", "resource_types", "operations", "categories", "categories_provisional", "preventive_control"];
function watchFromDoc(w) {
  const ops = w.operations || [], any = !ops.length;
  return { id: w.id || "", name: w.name || "", description: w.description || "", severity: w.severity || "MEDIUM", enabled: w.enabled !== false,
    categories: (w.categories || []).join(", "), categoriesProvisional: w.categories_provisional, preventive_control: w.preventive_control || "",
    types: w.resource_types || [], ev: { created: any || ops.includes("created"), deleted: any || ops.includes("deleted"), changed: any || ops.some((o) => ["added", "removed", "changed"].includes(o)) },
    locked: Object.keys(w).some((k) => !WATCH_KEYS.includes(k)), base: w };      // paths / when / scope / notify are kept exactly as they are
}
function toWatch(f) {
  const o = { ...f.base, id: f.id.trim(), name: f.name.trim() || undefined, severity: f.severity };
  if (f.description.trim()) o.description = f.description.trim(); else delete o.description;
  reportFields(o, f);
  if (f.enabled === false) o.enabled = false; else delete o.enabled;
  if (!f.locked) {
    if (f.types.length) o.resource_types = f.types; else delete o.resource_types;
    const ops = evOut(f.ev); if (ops.length === 5) delete o.operations; else o.operations = ops;
  }
  return JSON.parse(JSON.stringify(o));
}

function diffDocs(a, b) {
  const idx = (d, k) => Object.fromEntries(((k === "w" ? (d.change_tracking || {}).watch : d.rules) || []).map((x) => [x.id, x]));
  const out = [];
  for (const [k, label] of [["r", "rule"], ["w", "change alert"]]) {
    const o = idx(a, k), n = idx(b, k);
    for (const id of Object.keys(n)) if (!o[id]) out.push(`Added ${label} ${id}`); else if (stable(o[id]) !== stable(n[id])) out.push(`Changed ${label} ${id}`);
    for (const id of Object.keys(o)) if (!n[id]) out.push(`Removed ${label} ${id}`);
  }
  const ignored = (d) => d.change_tracking?.activity_ignore_fields || [];
  for (const field of ignored(b).filter((field) => !ignored(a).includes(field))) out.push(`Suppress Activity field ${field}`);
  for (const field of ignored(a).filter((field) => !ignored(b).includes(field))) out.push(`Restore Activity field ${field}`);
  const strip = (d) => {
    const { watch, activity_ignore_fields, ...tracking } = d.change_tracking || {};
    return stable({ ...d, rules: undefined, change_tracking: Object.keys(tracking).length ? tracking : undefined });
  };
  if (strip(a) !== strip(b)) out.push("Changed global settings");
  return out;
}
const nextId = (ids, prefix) => { let n = 1; while (ids.includes(`${prefix}-${String(n).padStart(3, "0")}`)) n++; return `${prefix}-${String(n).padStart(3, "0")}`; };
// ---------------------------------------------------------------- small pieces
function Field({ label, hint, children }) {
  return <label className="fld"><span className="fl">{label}</span>{children}{hint && <span className="mute fh">{hint}</span>}</label>;
}
function reportFields(rule, form) {
  const categories = parseCategories(form.categories || "");
  const prevention = (form.preventive_control || "").trim();
  if (categories.length) rule.categories = categories; else delete rule.categories;
  if (!form.categoriesProvisional || !categories.length) delete rule.categories_provisional;
  if (prevention) rule.preventive_control = prevention; else delete rule.preventive_control;
}
function ReportFields({ form, set }) {
  return <>
    <Field label="Categories" hint="Separate labels with commas. For example, CIS,HIPAA adds two categories. You can add your own labels.">
      <input value={form.categories} onChange={(e) => set({ categories: e.target.value })} placeholder="CIS, HIPAA, OrgCMP" maxLength={575} />
    </Field>
    <Field label="Preventive control" hint="Optional. Describe what should prevent this issue from recurring.">
      <textarea rows={2} value={form.preventive_control} onChange={(e) => set({ preventive_control: e.target.value })} maxLength={500} />
    </Field>
  </>;
}
function RuleFilters({ value, onChange, shown, total, severities = SEVS }) {
  const id = useId();
  return <div className="rule-filters">
    <label><span id={`${id}-search`}>Search</span><input aria-labelledby={`${id}-search`} type="search" value={value.query} placeholder="Rule name or ID" onChange={(e) => onChange({ ...value, query: e.target.value })} /></label>
    <label><span id={`${id}-severity`}>Severity</span><select aria-labelledby={`${id}-severity`} value={value.severity} onChange={(e) => onChange({ ...value, severity: e.target.value })}>
      <option value="">All severities</option>{(severities === SEVS ? [...severities].reverse() : severities).map((s) => <option key={s} value={s}>{s}</option>)}
    </select></label>
    <label><span id={`${id}-status`}>Status</span><select aria-labelledby={`${id}-status`} value={value.enabled} onChange={(e) => onChange({ ...value, enabled: e.target.value })}>
      <option value="">All statuses</option><option value="on">Enabled</option><option value="off">Disabled</option>
    </select></label>
    <span className="mute" aria-live="polite">{shown} of {total} shown</span>
    {(value.query || value.severity || value.enabled) && <button type="button" className="btn ghost" onClick={() => onChange(DEFAULT_FILTERS)}>Clear filters</button>}
  </div>;
}
function Section({ title, count, hint, open, setOpen, actions, children }) {
  const titleId = useId();
  return (
    <section className="sect">
      <div className="sh" role="button" tabIndex={0} aria-expanded={open} aria-labelledby={titleId} onClick={() => setOpen(!open)}
        onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setOpen(!open); } }}>
        <span className="pm" aria-hidden>{open ? "−" : "+"}</span><b id={titleId}>{title}</b><span className="cnt">{count}</span><span className="mute shint">{hint}</span><span className="sp" />
        {open && actions && <span className="sact" onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>{actions}</span>}
      </div>
      {open && <div className="sb">{children}</div>}
    </section>
  );
}
function TypePicker({ types, setTypes, options, single }) {
  const rest = options.filter((t) => !types.includes(t.type));
  return (
    <div>
      <div className="chips">{types.map((t) => <button type="button" key={t} className="chip" onClick={() => setTypes(types.filter((x) => x !== t))}>{nice(t)} ✕</button>)}</div>
      {(!single || !types.length) && <select value="" onChange={(e) => e.target.value && setTypes(single ? [e.target.value] : [...types, e.target.value])}>
        <option value="">{types.length ? "Add another type…" : "Choose a resource type…"}</option>
        {rest.map((t) => <option key={t.type} value={t.type}>{nice(t.type)}{t.description ? ` — ${t.description.slice(0, 60)}` : ""}</option>)}
      </select>}
    </div>
  );
}
// ---------------------------------------------------------------- rule editor (ID, severity, name, description only)
const ID_RX = /^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$/;
function ReadOnly({ title, children }) {
  return <div className="readonly"><div className="rot"><b>{title}</b></div>{children}</div>;
}
// ---------------------------------------------------------------- required tags (function rule "required_tags")
const NAME_RX = /^[A-Za-z0-9_.\- ]+$/;
const refOf = (t) => (t.kind === "defined" ? `defined:${t.ns.trim()}.${t.key.trim()}` : `freeform:${t.key.trim()}`);
function tagsFromSettings(st = {}) {
  const out = (st.required || []).map((ref) => {
    const kind = ref.startsWith("defined:") ? "defined" : "freeform", rest = ref.slice(ref.indexOf(":") + 1);
    const [ns, ...k] = kind === "defined" ? rest.split(".") : ["", rest];
    const allowed = (st.allowed_values || {})[ref], pat = (st.value_patterns || {})[ref];
    return { kind, ns, key: kind === "defined" ? k.join(".") : rest, mode: allowed ? "oneof" : pat ? "pattern" : "any", values: allowed || [], pattern: pat || "", input: "" };
  });
  return out.length ? out : [{ kind: "defined", ns: "", key: "", mode: "any", values: [], pattern: "", input: "" }];
}
function tagsToSettings(tags, base = {}) {
  const required = [], allowed_values = {}, value_patterns = {};
  for (const t of tags) {
    const ref = refOf(t); required.push(ref);
    if (t.mode === "oneof") allowed_values[ref] = t.values; else if (t.mode === "pattern") value_patterns[ref] = t.pattern.trim();
  }
  const st = { ...base, required };
  delete st.allowed_values; delete st.value_patterns;
  if (Object.keys(allowed_values).length) st.allowed_values = allowed_values;
  if (Object.keys(value_patterns).length) st.value_patterns = value_patterns;
  return st;
}
function tagProblem(tags) {
  if (!tags.length) return "Add at least one tag.";
  const seen = new Set();
  for (const [i, t] of tags.entries()) {
    const n = `Tag ${i + 1}`;
    if (t.kind === "defined" && (!t.ns.trim() || !NAME_RX.test(t.ns.trim()) || t.ns.includes("."))) return `${n}: enter the tag namespace, for example Finance (letters and numbers, no dots).`;
    if (!t.key.trim() || !NAME_RX.test(t.key.trim())) return `${n}: enter the tag key, for example CostCenter.`;
    const ref = refOf(t);
    if (seen.has(ref)) return `${n}: ${ref.split(":")[1]} is listed twice.`;
    seen.add(ref);
    if (t.mode === "oneof" && !t.values.length) return `${n}: add at least one allowed value, or choose "Any value".`;
    if (t.mode === "pattern") { if (!t.pattern.trim()) return `${n}: enter a pattern, or choose "Any value".`; try { new RegExp(t.pattern); } catch { return `${n}: that pattern is not valid.`; } }
  }
  return "";
}
function TagsEditor({ tags, setTags }) {
  const upd = (i, p) => setTags(tags.map((t, j) => (j === i ? { ...t, ...p } : t)));
  const addValue = (i) => { const t = tags[i], v = t.input.trim().replace(/,$/, ""); if (v && !t.values.includes(v)) upd(i, { values: [...t.values, v], input: "" }); else upd(i, { input: "" }); };
  return (
    <div className="tagsed">
      {tags.map((t, i) => (
        <div key={i} className="card tagrow">
          <div className="two">
            <Field label="Kind of tag"><select value={t.kind} onChange={(e) => upd(i, { kind: e.target.value })}>
              <option value="defined">Defined tag (namespace + key)</option><option value="freeform">Free-form tag (key only)</option></select></Field>
            <div className="row" style={{ gap: 8, alignItems: "flex-end" }}>
              {t.kind === "defined" && <Field label="Namespace"><input value={t.ns} placeholder="Finance" onChange={(e) => upd(i, { ns: e.target.value })} /></Field>}
              <Field label="Key"><input value={t.key} placeholder={t.kind === "defined" ? "CostCenter" : "Owner"} onChange={(e) => upd(i, { key: e.target.value })} /></Field>
            </div>
          </div>
          <Field label="Value"><select value={t.mode} onChange={(e) => upd(i, { mode: e.target.value })}>
            <option value="any">Any value (the tag just has to be there)</option><option value="oneof">Must be one of these values</option><option value="pattern">Must match a pattern (advanced)</option></select></Field>
          {t.mode === "oneof" && <div>
            <div className="chips">{t.values.map((v) => <button type="button" key={v} className="chip" onClick={() => upd(i, { values: t.values.filter((x) => x !== v) })}>{v} ✕</button>)}</div>
            <div className="row" style={{ gap: 6 }}><input value={t.input} placeholder="Type a value, then press Enter" onChange={(e) => upd(i, { input: e.target.value })}
              onKeyDown={(e) => { if (e.key === "Enter" || e.key === ",") { e.preventDefault(); addValue(i); } }} onBlur={() => t.input.trim() && addValue(i)} />
              <button type="button" className="btn ghost" onClick={() => addValue(i)}>Add value</button></div></div>}
          {t.mode === "pattern" && <Field label="Pattern" hint="A regular expression, for example ^[a-z.]+@example\.com$ accepts only company email addresses."><input value={t.pattern} onChange={(e) => upd(i, { pattern: e.target.value })} /></Field>}
          {tags.length > 1 && <div className="rb"><button type="button" className="btn ghost danger" onClick={() => setTags(tags.filter((_, j) => j !== i))}>Remove this tag</button></div>}
        </div>))}
      <button type="button" className="btn ghost" onClick={() => setTags([...tags, { kind: "defined", ns: "", key: "", mode: "any", values: [], pattern: "", input: "" }])}>+ Add another tag</button>
      {!tagProblem(tags) && <div className="preview">A resource is flagged when it is missing any of: {tags.map((t) => <b key={refOf(t)}>{t.key.trim()}{t.mode === "oneof" ? ` (${t.values.join(" / ")})` : t.mode === "pattern" ? " (matching the pattern)" : ""}{" "}</b>)}</div>}
    </div>
  );
}

function RuleEditor({ initial, ids, isNew, onSave, onCancel }) {
  const { Drawer } = useUI();
  const oldId = isNew ? "" : initial.id;
  const [f, setF] = useState(() => ({ id: initial.id || nextId(ids, initial.plugin ? "CUS" : "RULE"), name: initial.name || "", description: initial.description || "",
    categories: (initial.categories || []).join(", "), categoriesProvisional: initial.categories_provisional, preventive_control: initial.preventive_control || "",
    severity: initial.severity || "MEDIUM", notify: (initial.notify || {}).mode !== "none" }));
  const [err, setErr] = useState("");
  const isTags = initial.plugin === "required_tags";
  const [tags, setTags] = useState(() => tagsFromSettings(initial.settings));
  const hasInput = !!initial.plugin && !isTags && !/^cis_/.test(initial.plugin);
  const [inText, setInText] = useState(() => JSON.stringify(initial.settings || {}, null, 2));
  let inParsed = {}, inProblem = "";
  if (hasInput) {
    try { inParsed = inText.trim() ? JSON.parse(inText) : {}; if (inParsed === null || typeof inParsed !== "object" || Array.isArray(inParsed)) inProblem = "Input must be a JSON object."; else if (inText.length > 4096) inProblem = "Input is larger than 4 KB."; }
    catch (e) { inProblem = "Not valid JSON: " + e.message; }
  }
  const set = (p) => setF((s) => ({ ...s, ...p }));
  const types = (initial.resource_types || [initial.resource_type]).filter(Boolean);
  const buildRule = () => {
    const id = f.id.trim();
    if (!ID_RX.test(id)) return setErr("The ID needs 2 to 64 characters: letters, numbers, dot, dash or underscore.");
    if (ids.filter((i) => i !== oldId).includes(id)) return setErr(`A rule with ID ${id} already exists.`);
    const r = { ...initial, id, severity: f.severity };
    if (isTags) { const p = tagProblem(tags); if (p) return setErr(p); r.settings = tagsToSettings(tags, initial.settings); }
    if (hasInput) { if (inProblem) return setErr(inProblem); if (Object.keys(inParsed).length) r.settings = inParsed; else delete r.settings; }
    if (f.name.trim()) r.name = f.name.trim(); else delete r.name;
    if (f.description.trim()) r.description = f.description.trim(); else delete r.description;
    reportFields(r, f);
    const n = { ...(initial.notify || {}) };
    if (f.notify) { if (n.mode === "none") delete n.mode; } else n.mode = "none";
    if (Object.keys(n).length) r.notify = n; else delete r.notify;
    setErr("");
    return JSON.parse(JSON.stringify(r));
  };
  const save = () => { const rule = buildRule(); if (rule) onSave(rule); };
  return (
    <Drawer onClose={onCancel}>
      <h2>{isNew ? "New rule using a function" : `Edit ${oldId}`}</h2>
      <div className="two">
        <Field label="Rule ID"><input value={f.id} onChange={(e) => set({ id: e.target.value })} /></Field>
        <Field label="Severity"><select value={f.severity} onChange={(e) => set({ severity: e.target.value })}>{SEVS.map((s) => <option key={s}>{s}</option>)}</select></Field>
      </div>
      {!isNew && f.id.trim() !== oldId && <div className="rowprob">Changing the ID starts a fresh history: findings under {oldId} show as resolved and new ones appear under {f.id.trim() || "the new ID"}.</div>}
      <Field label="Name" hint="Shown in findings and alert emails."><input value={f.name} onChange={(e) => set({ name: e.target.value })} /></Field>
      <Field label="Description"><textarea rows={4} value={f.description} placeholder="Say what is checked and why it matters, in plain English." onChange={(e) => set({ description: e.target.value })} /></Field>
      <ReportFields form={f} set={set} />
      <div className="alertsw"><Toggle on={f.notify} set={(v) => set({ notify: v })} title="Send notifications for findings of this rule" />
        <span><b>{f.notify ? "Notifications are on" : "Notifications are off"}</b><span className="mute"> {f.notify ? "New findings from this rule are sent to your notification topic." : "Findings are still recorded and shown in the viewer, but nobody is notified."}</span></span></div>
      {hasInput && <div className="fld"><span className="fl">Input for the function (ctx.settings)</span>
        <span className="mute fh">JSON that is passed to the function as <code>ctx.settings</code> every time this rule runs. Change it and save, and the next run uses the new values. Up to 4 KB.</span>
        <textarea className={"code" + (inProblem ? " bad" : "")} rows={8} spellCheck={false} value={inText} aria-invalid={!!inProblem} onChange={(e) => setInText(e.target.value)} />
        {inProblem && <div className="polerr" role="alert">{inProblem}</div>}</div>}
      {isTags && <div className="fld"><span className="fl">Required tags</span><span className="mute fh">Every resource this rule covers must carry each tag below. Add as many as you need.</span><TagsEditor tags={tags} setTags={setTags} /></div>}
      <ReadOnly title="What this rule checks">
        {initial.plugin && <div>Function: <code>{initial.plugin}</code></div>}
        {types.length > 0 && <div className="chips">{types.map((t) => <span key={t} className="chip static">{nice(t)}</span>)}</div>}
        <div className="mute">{ruleSummary(initial)}</div>
      </ReadOnly>
      <RuleTest api={adminApi} buildRule={buildRule} testKey={JSON.stringify([f, tags, inText])} />
      {err && <div className="err">{err}</div>}
      <div className="row" style={{ marginTop: 14 }}><button className="btn" onClick={save}>{isNew ? "Add rule" : "Apply"}</button><button className="btn ghost" onClick={onCancel}>Cancel</button><span className="mute">Nothing is saved to the bucket until you press Save changes.</span></div>
    </Drawer>
  );
}

// ---------------------------------------------------------------- change alert editor
function Toggle({ on, set, title, disabled }) {
  return <label className="sw" title={title}><input type="checkbox" aria-label={title} checked={on} disabled={disabled} onChange={(e) => set(e.target.checked)} /><i /></label>;
}
function WatchEditor({ initial, catalog, ids, isNew, mode, onSave, onCancel }) {
  const { Drawer } = useUI();
  const oldId = isNew ? "" : initial.id;
  const [f, setF] = useState(() => { const x = watchFromDoc(initial); x.locked = !isNew; if (!x.id) x.id = nextId(ids, mode === "event" ? "EVT" : "CHG"); return x; });
  const evT = catalog.event_types || [], isEv = mode === "event";
  const typeOptions = catalog.resource_types.filter((t) => (evT.includes(t.type) ? isEv : !isEv));
  const [err, setErr] = useState("");
  const set = (p) => setF((s) => ({ ...s, ...p }));
  const w = toWatch(f);
  const save = () => {
    const id = f.id.trim();
    if (!ID_RX.test(id)) return setErr("The ID needs 2 to 64 characters: letters, numbers, dot, dash or underscore.");
    if (ids.filter((i) => i !== oldId).includes(id)) return setErr(`An alert with ID ${id} already exists.`);
    if (!f.locked && !evOut(f.ev).length) return setErr("Choose at least one thing to alert on.");
    onSave(w);
  };
  return (
    <Drawer onClose={onCancel}>
      <h2>{isNew ? (isEv ? "New event alert" : "New change alert") : `Edit ${oldId}`}</h2>
      <div className="alertsw"><Toggle on={f.enabled} set={(v) => set({ enabled: v })} title="Send the alert or turn it off" />
        <span><b>{f.enabled ? "Alert is on" : "Alert is off"}</b><span className="mute"> Every change to every resource is always recorded, with its OCID. This switch only decides whether you are notified.</span></span></div>
      <div className="two">
        <Field label="Alert ID"><input value={f.id} onChange={(e) => set({ id: e.target.value })} /></Field>
        <Field label="Severity"><select value={f.severity} onChange={(e) => set({ severity: e.target.value })}>{SEVS.map((s) => <option key={s}>{s}</option>)}</select></Field>
      </div>
      {!isNew && f.id.trim() !== oldId && <div className="rowprob">Changing the ID makes this a different alert in the records from now on.</div>}
      <Field label="Name" hint="Shown in the alert email."><input value={f.name} placeholder="e.g. Internet gateway created" onChange={(e) => set({ name: e.target.value })} /></Field>
      <Field label="Description"><textarea rows={3} value={f.description} placeholder="Say what this alert tells you and why it matters." onChange={(e) => set({ description: e.target.value })} /></Field>
      <ReportFields form={f} set={set} />
      {f.locked ? <ReadOnly title="What this alert watches">
        {f.types.length > 0 && <div className="chips">{f.types.map((t) => <span key={t} className="chip static">{nice(t)}</span>)}</div>}
        <div className="mute">Alerts when {watchSentence(w)}.</div></ReadOnly> : <>
        <Field label="Which resources?" hint={isEv ? "Leave empty to watch every event-driven type. This cannot be changed after the alert is created." : "Leave empty to watch every scanned resource type. This cannot be changed after the alert is created."}><TypePicker types={f.types} setTypes={(t) => set({ types: t })} options={typeOptions} /></Field>
        <div className="fld"><span className="fl">Alert me when</span>
          <div className="checks">{EVENTS.map(([k, t]) => <label key={k} className="check"><input type="checkbox" checked={f.ev[k]} onChange={(e) => set({ ev: { ...f.ev, [k]: e.target.checked } })} />{t}</label>)}</div></div>
        <div className="preview">This alert fires when <b>{watchSentence(w)}</b>.</div></>}
      {err && <div className="err">{err}</div>}
      <div className="row" style={{ marginTop: 14 }}><button className="btn" onClick={save}>{isNew ? "Add alert" : "Apply"}</button><button className="btn ghost" onClick={onCancel}>Cancel</button>
        <span className="mute">Nothing is saved to the bucket until you press Save changes.</span></div>
    </Drawer>
  );
}

function AuditEventEditor({ onClose, onAdded }) {
  const { Drawer } = useUI();
  const [form, setForm] = useState({ event_name: "", compartment_id: "" });
  const [reportForm, setReportForm] = useState({ categories: "", preventive_control: "" });
  const [title, setTitle] = useState(""), [severity, setSeverity] = useState("MEDIUM");
  const [result, setResult] = useState(null), [eventType, setEventType] = useState("");
  const monitoredMatch = result && (result.regions || [result]).some((row) =>
    row.monitored !== false && row.matches.some((match) => match.event_type === eventType));
  const matchingCount = result?.regions?.filter((row) => row.monitored).reduce((total, row) =>
    total + (row.matches.find((match) => match.event_type === eventType)?.count || 0), 0) || 0;
  const sample = result?.samples.find((row) => row.event_type === eventType);
  const [busy, setBusy] = useState(""), [error, setError] = useState("");
  const change = (field, value) => {
    setForm((current) => ({ ...current, [field]: value }));
    setResult(null); setEventType(""); setError("");
  };
  const submit = async (add) => {
    setError(""); setBusy(add ? "add" : "preview");
    if (!add) {
      setResult(null); setEventType("");
    }
    try {
      if (add) {
        const payload = { ...form, event_type: eventType, name: title, severity };
        reportFields(payload, reportForm);
        const saved = await adminApi("POST", "audit-event-add", payload);
        await onAdded(saved);
      } else {
        const preview = await adminApi("POST", "audit-event-preview", form);
        setResult(preview);
        setEventType(preview.matches.length === 1 ? preview.matches[0].event_type : "");
      }
    } catch (e) { setError(e.message); } finally { setBusy(""); }
  };
  return <Drawer onClose={onClose}>
    <h2>New Audit event alert</h2>
    <p className="mute">In OCI Audit, open a recent event and copy <code>data.eventName</code>, such as <code>CreateVnic</code>.</p>
    <fieldset className="audit-event-form" disabled={!!busy}>
      <Field label="Audit event name"><input value={form.event_name} placeholder="UpdateBucket" maxLength={128} onChange={(e) => change("event_name", e.target.value)} /></Field>
      <div className="fld">
        <span className="fl">Preview compartment</span>
        <CompartmentPicker value={form.compartment_id} onChange={(value) => change("compartment_id", value)}
          accessibleLabel="Preview compartment" />
        <span className="mute fh">Tenancy root includes all compartments. Pick a compartment to narrow the search.</span>
      </div>
      <p className="mute"><b>Search window</b> · Last hour</p>
      <ActionButton className="btn ghost" working="Searching…" disabled={!form.event_name.trim() || !form.compartment_id} onClick={() => submit(false)}>Preview matches</ActionButton>
      {result && <div className="explain" aria-live="polite">
        <b>{result.matches.length ? "Successful events found" : result.regions?.every((row) => row.error) ? "Preview could not search OCI Audit" : "No matches in the completed searches"}</b>
        <div className="mute">Audit events from the last hour</div>
        {result.truncated && <p className="mute">Some regions returned partial results. Run Preview again to retry.</p>}
        <div className="tblwrap">
          <ResizableTable layout="audit-matches" className="fntbl" aria-label="Audit matches by region">
            <thead><tr><th scope="col">Region</th><th scope="col">Matches</th><th scope="col">Preview status</th><th scope="col">Alert delivery</th></tr></thead>
            <tbody>{(result.regions || [result]).map((row) => <tr key={row.region}>
              <td>{row.region}</td>
              <td>{row.error ? "—" : row.matches.filter((x) => !eventType || x.event_type === eventType).reduce((sum, x) => sum + x.count, 0)}</td>
              <td>{row.error ? <span className="err">{row.error}</span> : row.truncated ? "Partial search" : "Searched"}</td>
              <td>{row.monitored === false ? "Not configured" : "Monitored"}</td>
            </tr>)}</tbody>
          </ResizableTable>
        </div>
        {!!result.matches.length && <>
          <Field label="Event type"><select value={eventType} onChange={(e) => setEventType(e.target.value)}>
            <option value="">Choose a matching type</option>{result.matches.map((x) => <option key={x.event_type} value={x.event_type}>{x.event_type} ({x.count})</option>)}
          </select></Field>
          <ul>{result.samples.filter((x) => !eventType || x.event_type === eventType).map((x, i) =>
            <li key={i}>{when(x.event_time)} · <OcidText value={x.resource_name || x.resource_id || "Resource unavailable"} /></li>)}</ul>
        </>}
      </div>}
      {eventType && !monitoredMatch && <p className="mute">Choose an event type with a match in a monitored region to add an alert.</p>}
      {eventType && monitoredMatch && <>
        <Field label="Alert name"><input value={title} placeholder={`Audit event ${form.event_name.trim()}`} maxLength={120} onChange={(e) => setTitle(e.target.value)} /></Field>
        <Field label="Alert severity"><select value={severity} onChange={(e) => setSeverity(e.target.value)}>{SEVS.map((s) => <option key={s}>{s}</option>)}</select></Field>
        <ReportFields form={reportForm} set={(patch) => setReportForm((current) => ({ ...current, ...patch }))} />
        <div className="feature-panel">
          <h3>Test before enabling</h3>
          <p><b>{matchingCount}</b> successful matches in the last hour in monitored regions for this preview.</p>
          <p className="hint">Each new match can produce one alert if notifications are configured and the severity meets the notification threshold.</p>
          <NotificationSample notification={{ subject: `[${severity}] OCI Config Guard · ${title.trim() || form.event_name.trim()}`,
            body: [`Event: ${eventType}`, sample?.event_time && `When: ${when(sample.event_time)}`,
              sample && `Resource: ${sample.resource_name || sample.resource_id || "Unavailable"}`].filter(Boolean).join("\n") }} />
        </div>
        <p className="mute">Add alert checks the last hour again and confirms delivery before saving.</p>
        <ActionButton className="btn" working="Adding alert…" onClick={() => submit(true)}>Add alert</ActionButton>
      </>}
    </fieldset>
    {error && <p className="err" role="alert">{error}</p>}
  </Drawer>;
}

// ---------------------------------------------------------------- creating a function
export function CopyButton({ text, children, ...props }) {
  const [result, setResult] = useState("");
  useEffect(() => {
    if (!result) return;
    const timer = setTimeout(() => setResult(""), 1500);
    return () => clearTimeout(timer);
  }, [result]);
  const copy = async () => {
    setResult("");
    try {
      await navigator.clipboard.writeText(text);
      setResult("Copied");
    } catch {
      setResult("Couldn't copy");
    }
  };
  return <ActionButton {...props} working="Copying…" onClick={copy}>{result || children}</ActionButton>;
}
function download(name, text) {
  const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" })); a.download = name; document.body.appendChild(a); a.click(); a.remove();
}
function Code({ text, label }) {
  return <div className="codebox"><pre>{text}</pre><CopyButton className="btn ghost" text={text}>{label || "Copy"}</CopyButton></div>;
}
const functionSteps = ["Rule details", "Python code", "Permissions"];

export function FunctionGuide({ ids, checks, existing, dirty, onClose, onCreated }) {
  const { Drawer } = useUI();
  const [step, setStep] = useState(existing ? 1 : 0);
  const [rule, setRule] = useState(() => ({
    id: nextId(ids, "CUS"), name: "", description: "", severity: "MEDIUM", notify: false,
  }));
  const [name, setName] = useState(existing?.name || "");
  const [code, setCode] = useState("");
  const [fileName, setFileName] = useState("");
  const [dragging, setDragging] = useState(false);
  const [settings, setSettings] = useState(() => existing?.settings ? JSON.stringify(existing.settings, null, 2) : "");
  const [policy, setPolicy] = useState(() => (existing?.policy?.statements || []).join("\n"));
  const [compartment, setCompartment] = useState(existing?.policy?.compartment_id || "");
  const [root, setRoot] = useState("");
  const [errors, setErrors] = useState([]);
  const [reviewed, setReviewed] = useState(false);
  const chooser = useRef(null);
  const fileRequest = useRef(0);
  const set = (patch) => setRule((current) => ({ ...current, ...patch }));
  const statements = policy.split("\n").map(policyBody).filter(Boolean);
  const invalidPolicies = policyProblems(policy);
  const needsRoot = Boolean(statements.some((text) => text.endsWith(" in tenancy")) && root && compartment !== root);
  const exampleInput = JSON.stringify({ input1: "example" }, null, 2);
  const validName = /^[a-z][a-z0-9_]{1,40}$/.test(name);
  const pick = async (files) => {
    if (!files.length) return;
    const request = ++fileRequest.current;
    setCode("");
    setFileName("");
    setReviewed(false);
    if (files.length !== 1 || !/\.py$/i.test(files[0].name)) {
      setErrors(["Choose one Python (.py) file."]);
      return;
    }
    const [file] = files;
    if (file.size > 1024 * 1024) { setErrors(["The file is larger than 1 MB."]); return; }
    try {
      const text = await file.text();
      if (request !== fileRequest.current) return;
      setCode(text);
      setFileName(file.name);
      setErrors(text.trim() ? [] : ["The Python file is empty."]);
    } catch { if (request === fileRequest.current) setErrors(["The Python file could not be read."]); }
  };
  const validateRule = () => {
    const id = rule.id.trim();
    if (!ID_RX.test(id)) return "Enter a rule ID with 2 to 64 letters, numbers, dots, dashes or underscores.";
    if (ids.includes(id)) return `Rule ${id} already exists. Choose a new ID.`;
    if (!rule.name.trim()) return "Enter a rule name.";
    return "";
  };
  const validateCode = () => {
    if (!validName) return "Use 2 to 41 lowercase letters, digits or underscores for the function name, starting with a letter.";
    if (!existing && checks.some((item) => item.name === name)) return "That function name is already in use.";
    if (!code.trim()) return "Upload a Python (.py) file.";
    if (new Blob([code]).size > 1024 * 1024) return "The Python file is larger than 1 MB.";
    return "";
  };
  const readInput = () => {
    const input = settings.trim() ? JSON.parse(settings) : {};
    if (!input || typeof input !== "object" || Array.isArray(input) || new Blob([settings]).size > 4096) {
      throw new Error("Function input must be a JSON object up to 4 KB.");
    }
    return input;
  };
  const validatePython = () => {
    const error = validateCode();
    if (error) return error;
    try { readInput(); }
    catch (e) { return `Function input is invalid. ${e.message}`; }
    return "";
  };
  const next = () => {
    const error = step === 0 ? validateRule() : validatePython();
    setErrors(error ? [error] : []);
    if (error) return;
    if (step === 0 && !name) {
      const suffix = rule.id.trim().toLowerCase().replace(/[^a-z0-9_]/g, "_");
      setName((/^[a-z]/.test(suffix) ? suffix : `check_${suffix}`).slice(0, 41));
    }
    setStep(step + 1);
  };
  const create = async () => {
    if (dirty) { setErrors(["Save or discard your other Admin edits first."]); return; }
    setErrors([]);
    try {
      const input = readInput();
      const saved = await adminApi("POST", "custom", {
        action: "upload", name, code, description: existing?.description || rule.description.trim(),
        ...(existing ? { settings: input } : { rule: {
          id: rule.id.trim(), name: rule.name.trim(), description: rule.description.trim(),
          severity: rule.severity, ...(rule.notify ? {} : { notify: { mode: "none" } }),
          ...(Object.keys(input).length ? { settings: input } : {}),
        } }),
        ...(existing || statements.length ? { policy: { compartment_id: compartment, statements } } : {}),
      });
      await onCreated(saved);
    } catch (error) { setErrors(error.errors || [error.message]); }
  };
  return <Drawer onClose={onClose}>
    <div className="function-wizard">
      <h2>{existing ? "Upload a new function version" : "Create a function-based rule"}</h2>
        <ol className="wizard-progress" aria-label="Rule setup steps">
          {functionSteps.slice(existing ? 1 : 0).map((label, index) => <li key={label} aria-current={index + (existing ? 1 : 0) === step ? "step" : undefined}>
            <span>{index + 1}</span>{label}
          </li>)}
        </ol>
        {step === 0 && <section className="wizard-stage" aria-label="Rule details">
          <div className="two">
            <Field label="Rule ID"><input value={rule.id} onChange={(e) => set({ id: e.target.value })} /></Field>
            <Field label="Severity"><select value={rule.severity} onChange={(e) => set({ severity: e.target.value })}>
              {SEVS.map((severity) => <option key={severity}>{severity}</option>)}
            </select></Field>
          </div>
          <Field label="Rule name"><input value={rule.name} onChange={(e) => set({ name: e.target.value })} /></Field>
          <Field label="Description" hint="Describe what the rule checks."><textarea rows={3} value={rule.description} onChange={(e) => set({ description: e.target.value })} /></Field>
          <label className="chk"><input type="checkbox" checked={rule.notify} onChange={(e) => set({ notify: e.target.checked })} /> Notify new findings by email</label>
        </section>}
        {step === 1 && <section className="wizard-stage" aria-label="Python code">
          <Field label="Function name" hint="The starter file uses this name automatically.">
            <input value={name} readOnly={Boolean(existing)} onChange={(e) => { setName(e.target.value); setReviewed(false); }} />
          </Field>
          <ol className="wizard-how">
            <FunctionTemplateSteps name={name} validName={validName} Code={Code} download={download} />
            <li>
              <h3>Upload your Python file</h3>
              <input type="file" accept=".py,text/x-python" hidden ref={chooser} onChange={(e) => { void pick(Array.from(e.target.files)); e.target.value = ""; }} />
              <div className={`python-upload${dragging ? " dragging" : ""}`}
                onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
                onDragLeave={(e) => { if (!e.currentTarget.contains(e.relatedTarget)) setDragging(false); }}
                onDrop={(e) => { e.preventDefault(); setDragging(false); void pick(Array.from(e.dataTransfer.files)); }}>
                <button className="btn ghost" type="button" onClick={() => chooser.current?.click()}>{fileName ? "Replace Python file" : "Choose Python file"}</button>
                <span className="mute">Or drop one .py file here, up to 1 MB.</span>
                {fileName && <strong role="status">{fileName}</strong>}
              </div>
            </li>
          </ol>
          <details className="wizard-snippet"><summary>Advanced settings (optional)</summary>
            <p>Use this field for custom input your Python code reads. For the JSON below, read the value with <code>ctx.settings.get("input1")</code>. The starter examples run with this field blank.</p>
            <Code text={exampleInput} label="Copy input JSON" />
            <Field label="Function input" hint="Enter a JSON object up to 4 KB.">
              <textarea className="code" rows={4} spellCheck={false} value={settings} onChange={(e) => setSettings(e.target.value)} />
            </Field>
          </details>
        </section>}
        {step === 2 && <section className="wizard-stage" aria-label="Permissions">
          <FunctionTemplatePermissions Code={Code} />
          <Field label="IAM statements (optional)" hint="Add permissions if the custom-check Function needs access to the OCI resources your code reads.">
            <textarea className="code" rows={4} spellCheck={false} value={policy}
              placeholder="Allow any-user to read buckets in compartment id COMPARTMENT_OCID"
              onChange={(e) => { setPolicy(e.target.value); setReviewed(false); }} />
          </Field>
          {statements.length > 0 && <>
            <p className="mute">Choose where to attach the policy. Statements that grant access in tenancy must be attached at the root.</p>
            <CompartmentPicker value={compartment} onChange={(value) => { setCompartment(value); setReviewed(false); }} onRoot={setRoot} />
          </>}
          {needsRoot && <p className="err">Choose the tenancy root for tenancy-wide statements.</p>}
          {invalidPolicies.length > 0 && <ul className="err">{invalidPolicies.map((error) => <li key={error}>{error}</li>)}</ul>}
          <div className="wizard-review">{existing ? <strong>{name}</strong> : <>
            <strong>{rule.id.trim()} · {rule.name.trim()}</strong><span>Severity {rule.severity} · Function {name}</span>
          </>}</div>
          <label className="chk"><input type="checkbox" checked={reviewed} onChange={(e) => setReviewed(e.target.checked)} /> I reviewed the code and requested permissions.</label>
        </section>}
        {errors.length > 0 && <ul className="err" role="alert">{errors.map((error, i) => <li key={i}>{error}</li>)}</ul>}
        <div className="wizard-actions">
          {step > (existing ? 1 : 0) && <button className="btn ghost" type="button" onClick={() => { setErrors([]); setStep(step - 1); }}>Back</button>}
          {step < 2 ? <button className="btn" type="button" onClick={next}>Next</button> :
            <ActionButton className="btn" working="Saving…" disabled={dirty || !reviewed || needsRoot || invalidPolicies.length > 0 || (statements.length > 0 && !compartment)}
              onClick={create}>Submit for review</ActionButton>}
        </div>
    </div>
  </Drawer>;
}

// ---------------------------------------------------------------- status: where things are and whether they work
const ago = (iso) => { if (!iso) return "never"; const sec = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000); return sec < 90 ? "just now" : sec < 7200 ? `${Math.round(sec / 60)} min ago` : sec < 172800 ? `${Math.round(sec / 3600)} h ago` : `${Math.round(sec / 86400)} days ago`; };
const when = (iso) => (iso ? new Date(iso).toLocaleString() : "");
function CopyId({ id, name }) {
  return <ResourceOcid id={id} name={name} short />;
}
function Where({ locs, keys, title = "Where is it saved?" }) {
  const list = (locs || []).filter((l) => !keys || keys.includes(l.key));
  if (!list.length) return null;
  return (
    <Expander label={title}>
      {list.map((l) => (
        <div key={l.key} className="loc">
          <div><b>{l.label}</b> {l.url ? <a href={l.url} target="_blank" rel="noreferrer" title="Open this bucket in the OCI Console">{l.bucket} ↗</a> : <span className="mono">{l.bucket}</span>}
            <span className="mute"> · namespace {l.namespace || "?"} · {l.region || "?"}</span></div>
          <div className="mute">{l.note}</div>
          <ul>{l.objects.map((o) => <li key={o.name}><code>{o.name}</code> <span className="mute">{o.what}</span></li>)}</ul>
        </div>))}
    </Expander>
  );
}

function LocalCheck({entry}) {
  const code = reproduction(entry);
  return code && <details>
    <summary>Reproduce this OCI call in Python</summary>
    <p>Install the oci package and set OCI_PROFILE to your local profile. Use the same tenancy and region. Your permissions may differ from the scanner’s. This read-only example runs the SDK call, without the rest of the scan.</p>
    <CopyButton className="btn ghost" text={code}>Copy Python</CopyButton>
    <pre>{code}</pre>
  </details>;
}

function ScanErrorGroup({ group, compact = false }) {
  const [limit, setLimit] = useState(12);
  const { entries, kind, resource_type: type, action } = group;
  return <details className="scan-error-group">
    <summary>{compact ? "View affected resources and technical details" : <><b>{kind}</b> · {type.replaceAll("_", " ")} · {entries.length.toLocaleString()}</>}</summary>
    {!compact && <p>{action}</p>}
    <div className="scan-error-scroll">
      <ResizableTable layout="scan-issues" className="dt">
        <thead><tr><th scope="col">Region / job</th><th scope="col">Compartment / rule</th><th scope="col">Technical details</th></tr></thead>
        <tbody>{entries.slice(0, limit).map((entry, i) => <tr key={i}>
          <td>{entry.region || "—"}{entry.shard != null && <div className="mute">Shard {entry.shard}</div>}</td>
          <td>{entry.compartment === "/" ? "Tenancy root" : entry.compartment || "—"}
            {entry.rule_id && <div>Rule {entry.rule_id}</div>}</td>
          <td><details><summary>{entry.operation || "View error details"}{entry.resource_name && ` · ${entry.resource_name}`}</summary>
            <dl className="scan-error-triage">
              <dt>Affected resource</dt>
              <dd>{(entry.resource_type || type).replaceAll("_", " ")}{entry.resource_name && ` · ${entry.resource_name}`}
                {entry.resource_id ? <CopyId id={entry.resource_id} name={entry.resource_name} /> : !entry.resource_name && <div className="mute">The worker reported this error at the job level.</div>}</dd>
              {entry.domain_id && <><dt>Identity domain</dt><dd><CopyId id={entry.domain_id} name={entry.domain_name} /></dd></>}
              {entry.reason && <><dt>Possible reason</dt><dd>{entry.reason}</dd></>}
              <dt>What to do</dt><dd>{entry.action || action}</dd>
            </dl>
            <LocalCheck entry={entry}/>
            <details><summary>Original error message</summary>
              <pre><OcidText value={entry.error}/></pre>
              <dl className="scan-error-triage">{[["Error code",entry.code],["Exception",entry.exception_type],["HTTP status",entry.http_status],["OCI operation",entry.operation],["OCI message",entry.service_message],["Request ID",entry.request_id],["Unavailable fields",entry.unavailable_fields?.join(", ")]].filter(([,v])=>v).map(([k,v])=><Fragment key={k}><dt>{k}</dt><dd><OcidText value={v}/></dd></Fragment>)}</dl>
              {entry.trace && <details><summary>Stack trace</summary><pre>{entry.trace}</pre></details>}
              {entry.request_id && <CopyButton className="btn ghost" text={entry.request_id}>Copy OCI request ID</CopyButton>}
            </details>
          </details></td>
        </tr>)}</tbody>
      </ResizableTable>
    </div>
    {entries.length > limit && <button className="btn ghost" onClick={() => setLimit(limit + 12)}>Show more ({(entries.length - limit).toLocaleString()} left)</button>}
  </details>;
}

function ScanOverview({ status, error, dirty, onRun, onRefresh }) {
  const full = status?.last_full_run;
  const active = status?.run_active;
  const finished = full?.workers_finished;
  const dispatchFailed = full?.failed_dispatch || 0;
  const functions = status?.function_status;
  const worker = functions?.worker;
  const recentFailures = [worker?.failed, ...(worker?.recent_failures || [])].filter((record) => full && record?.run_id === full.run_id);
  const failures = [...new Map(recentFailures.map((record) =>
    [JSON.stringify([record.at, record.region, record.resource_type, record.shard, record.error]), record])).values()];
  const lastWorkerErrors = full?.run_id && worker?.completed?.run_id === full.run_id ? worker.completed.errors_total || 0 : 0;
  const orchestrator = functions?.orchestrator;
  const startFailed = orchestrator?.failed?.at > (orchestrator?.completed?.at || "");
  const fullRunning = active && active.run_id === full?.run_id;
  const incomplete = full && !fullRunning && (full.phase === "dispatching" || (finished != null && finished < full.workers));
  const runId = full?.run_id;
  const [review, setReview] = useState(null);
  const [retry, setRetry] = useState(0);
  const canReview = !!runId && !fullRunning;
  useEffect(() => {
    if (!canReview) return;
    let current = true;
    setReview({ runId, loading: true });
    adminApi("GET", "status-scan-errors").then((data) => {
      if (current) setReview(data.run_id === runId ? { runId, data } : { runId, error: "A newer scan started. Refresh scan status to review it." });
    }).catch((e) => { if (current) setReview({ runId, error: e.message }); });
    return () => { current = false; };
  }, [runId, canReview, finished, full?.retry_429?.phase, retry]);
  const details = canReview && review?.runId === runId ? review.data : null;
  const reviewError = review?.runId === runId && review?.error;
  const workerErrors = details?.total ?? lastWorkerErrors;
  const unassessed = runId && status?.cis_scan?.run_id === runId ? status.cis_scan.unassessed || [] : [];
  const recovery = full?.retry_429;
  const scan = [];
  const reviewing = canReview && !details && !reviewError;
  const partial = details && (details.unread_jobs || details.missing_details || details.health_omitted ||
    details.jobs_reviewed < details.jobs_expected);
  const coverage = partial || incomplete || startFailed || dispatchFailed || failures.length || unassessed.length ||
    full?.warnings?.length || (workerErrors && !details?.groups?.length && !reviewing && !fullRunning);
  const needsAttention = !!(coverage || workerErrors || recovery?.failed);
  if (error || reviewError) scan.push({state:"attention", title:"Scan results", label:"Unavailable",
    impact:"Compass could not read the latest scan.", action:"Refresh status. If this continues, check Admin access to scan results.", detail:error || reviewError});
  if (active || reviewing || (!status && !error)) scan.push({state:"progress", title:"Security scan", label:"Checking",
    impact:active ? "A scan is running." : "Reading scan results.", action:"Wait for the latest results."});
  if (status && !full && !active) scan.push({state:"attention", title:"Security scan", label:"Not checked",
    impact:"No full scan has been recorded.", action:"Run a full scan to check your resources."});
  if (recovery?.jobs) {
    const running = recovery.phase === "recovering";
    const cleared = !running && !recovery.failed && recovery.succeeded === recovery.jobs;
    scan.push({state:running ? "progress" : cleared ? "history" : "attention", title:"Throttled scan jobs",
      label:running ? "Retrying" : cleared ? "Recovered" : "Incomplete",
      impact:recovery.succeeded + " of " + recovery.jobs + " jobs cleared throttling.",
      action:recovery.failed ? "Check worker limits and rerun the scan after traffic falls." : "Check scan coverage for any remaining issues."});
  }
  for (const group of details?.groups || []) {
    const inaccessible = group.entries.some(entry => accessProblem(entry.code) || accessProblem(entry.http_status));
    const first = group.entries[0];
    scan.push({state:"attention", title:group.kind, label:inaccessible ? "Inaccessible" : "Failed", at:full.started_at,
      impact:[group.resource_type === "kms_key" ? "Vault keys" : group.resource_type.replaceAll("_"," "),
        group.entries.length === 1 && first?.resource_name, group.entries.length === 1 && first?.region,
        group.entries.length === 1 ? "1 affected check" : group.entries.length + " affected checks"].filter(Boolean).join(" · "),
      action:group.action, content:<ScanErrorGroup group={group} compact/>});
  }
  if (coverage) scan.push({state:"attention", title:"Scan coverage", label:startFailed ? "Startup failed" : "Incomplete",
    impact:unassessed.length ? unassessed.length + " controls could not be assessed." : "Some scan results are missing or need review.",
    action:"Open scan evidence below. Check failed jobs and permissions, then run a full scan."});
  return <section className="scan-overview" aria-label="Health & Operations">
    <div className="scan-overview-main">
      <div>
        <h2>Health &amp; Operations</h2>
        {full && <p>Last full scan started <time dateTime={full.started_at}>{when(full.started_at)}</time>
          {finished != null && <> · {finished} of {full.workers} jobs finished</>}</p>}
        {active && active.kind !== "recovery" && <p>{active.kind === "full" ? "Full scan" : "Targeted scan"} · {active.finished} of {active.workers} jobs finished</p>}
        {recovery?.jobs > 0 && <p role="status">Throttled jobs · {recovery.succeeded} of {recovery.jobs} recovered{recovery.failed > 0 && ` · ${recovery.failed} still need attention`}{recovery.phase === "recovering" && " · Retrying"}</p>}
        {error && <p className="err">{error}</p>}
      </div>
      <div className="scan-actions">
        <ActionButton className="btn ghost" working="Checking status…" onClick={async () => { await onRefresh(); setRetry(n => n+1); }}>Refresh status</ActionButton>
        <ActionButton className="btn" pending={!!active} startedAt={active?.started_at} working={active ? "Running…" : "Starting…"} disabled={dirty} onClick={onRun}
          title={dirty ? "Save your changes before running a scan" : "Run all saved rules and change alerts"}>Run full scan</ActionButton>
      </div>
    </div>
    <Health status={status} details={details} scan={scan}/>
    {(needsAttention || reviewError) && <details key={runId} className="scan-error-details">
      <summary>Scan evidence and job details</summary>
      {details?.health_omitted > 0 && <p>{details.health_omitted} past resource checks exceeded the history limit.</p>}
    {needsAttention && <ul className="scan-warnings">
      {workerErrors > 0 && <li>{details ? <>{details.groups.length} issue groups · {workerErrors.toLocaleString()} failed checks across {details.affected_jobs.toLocaleString()} jobs.</> :
        <>At least {workerErrors.toLocaleString()} scan {workerErrors === 1 ? "error was" : "errors were"} reported.</>}</li>}
      {details?.unread_jobs > 0 && <li>Could not read {details.unread_jobs} job {details.unread_jobs === 1 ? "result" : "results"}.</li>}
      {incomplete && !dispatchFailed && <li>The last full scan did not report all jobs as finished.</li>}
      {(full?.warnings || []).map((warning, i) => <li key={i}>{warning}</li>)}
    </ul>}
    {unassessed.length > 0 && <details className="scan-error-details"><summary>Unassessed CIS controls ({unassessed.length})</summary>
      <ul>{unassessed.map(c=>{
        const groups=(details?.groups || []).map(g=>({...g,entries:g.entries.filter(e=>e.rule_id===c.rule_id || e.job_rules?.includes(c.rule_id))})).filter(g=>g.entries.length);
        return <li key={c.rule_id}><details><summary><b>{c.rule_id}</b> · {c.reason}</summary>
          <p>Run <code>{runId}</code></p>{groups.map(g=><ScanErrorGroup key={g.kind+g.resource_type} group={g}/>)}
          {!groups.length && <p>{details?"No matching worker error was recorded for this control.":"Job error details are unavailable or still loading."}</p>}
        </details></li>;
      })}</ul></details>}
    {canReview && !details && !reviewError && <p role="status">Checking job results…</p>}
    {reviewError && <div className="row"><p className="err">{reviewError}</p><button className="btn ghost" onClick={() => setRetry(retry + 1)}>Retry error details</button></div>}
      {details && <p>{details.jobs_reviewed} of {details.jobs_expected} planned jobs reviewed. {details.clean_job_pct != null && <>{details.clean_job_pct}% of planned jobs finished without recorded errors. </>}Run ID <code>{details.run_id}</code></p>}
      {!!details?.missing_details && <p>Workers recorded counts only for {details.missing_details} additional errors.</p>}
      {["Resource checks","Scan framework"].map(category=>{
        const groups=(details?.groups||[]).filter(g=>g.category===category);
        const system=category==="Scan framework";
        if (!groups.length && !(system && (startFailed || dispatchFailed || failures.length))) return null;
        return <details key={category}><summary>{category}</summary>
          {system && <ul className="scan-issue-list">      {startFailed && <li><details><summary>Scan startup failed on {when(orchestrator.failed.at)}.</summary>
        <p className="mono">{orchestrator.failed.error || "No error message was recorded."}</p>
        {orchestrator.failed.trace && <details><summary>Stack trace</summary><pre>{orchestrator.failed.trace}</pre></details>}
        {orchestrator.failed.run_id && <p>Run ID <code>{orchestrator.failed.run_id}</code></p>}
      </details></li>}
      {dispatchFailed > 0 && <li><details><summary>{dispatchFailed} {dispatchFailed === 1 ? "job could" : "jobs could"} not be started.</summary>
        <p>Check the orchestrator logs for run <code>{runId}</code>.</p>
        {(full.dispatch_errors || []).map((record, i) => <p key={i}>
          {[record.region, record.resource_type, record.shard != null ? `Shard ${record.shard}` : null].filter(Boolean).join(" · ")} <code>{record.error}</code>
        </p>)}
      </details></li>}
      {failures.length > 0 && <li><details><summary>View worker failures ({failures.length} recorded)</summary>
        {failures.map((record, i) => <div key={i}>{[record.region, record.resource_type, record.shard != null ? `Shard ${record.shard}` : null].filter(Boolean).join(" · ")} <code>{record.error}</code>{record.trace && <details><summary>Stack trace</summary><pre>{record.trace}</pre></details>}</div>)}
      </details></li>}
</ul>}
          {groups.map(group=><ScanErrorGroup key={group.kind+group.resource_type} group={group}/>)}</details>
      })}
    </details>}
  </section>;
}
function StatusNote({ st }) {
  if (st && st.deployment_missing) return <div className="mute strip">Bucket names and function IDs come from <code>deployment.json</code>, which Terraform writes to the config bucket. It was not found: re-apply the stack to add it. Everything else on this screen still works.</div>;
  return null;
}
function RunStrip({ st }) {
  if (!st) return null;
  const f = st.last_full_run, l = st.last_run, rf = st.rules_file || {}, sch = st.schedule;
  const prog = (r) => (r ? `${r.workers_finished ?? "?"} of ${r.workers} workers finished${r.failed_dispatch ? `, ${r.failed_dispatch} could not be started` : ""}` : "");
  return (
    <div className="strip">
      <div><b>Rules file</b> <code>{rf.object}</code> in bucket <code>{rf.bucket}</code>{rf.last_modified && <span className="mute"> · last saved {when(rf.last_modified)} ({ago(rf.last_modified)})</span>}</div>
      <div><b>Scan</b> {sch ? <span>{sch.cron === "0 20 * * *" && sch.time_zone === "America/Chicago" ? "Daily at 8:00 PM Central" : <><code>{sch.cron}</code> {sch.time_zone || "UTC"}</>}</span> : <span className="mute">No schedule found.</span>}</div>
      <div><b>Last full run</b> {f ? <span>{when(f.started_at)} ({ago(f.started_at)}) · {f.phase === "dispatching" ? `starting ${f.workers} workers (still in progress, or cut off if it never reports completion) · ` : ""}{prog(f)} · <span className="mono">{f.run_id}</span></span> : <span className="mute">none recorded yet</span>}</div>
      {l && f && l.run_id !== f.run_id && <div><b>Last run of one {l.kind}</b> <span>{l.target} · {when(l.started_at)} ({ago(l.started_at)}) · {prog(l)}</span></div>}
    </div>
  );
}
function EventsStrip({ st, capture }) {
  if (!st) return null;
  const rules = st.event_rules || [], ev = st.event_function, c = st.connector, fn = (st.functions || []).find((x) => x.role === "event");
  return (
    <div className="strip">
      <div className="flow"><span>Audit log</span><i>→</i><span>Connector Hub {c ? <CopyId id={c.id} name={c.name} /> : <em>not created</em>}</span><i>→</i><span>Event function {fn ? <CopyId id={fn.id} name={fn.name} /> : <em>not deployed</em>}</span><i>→</i><span>History bucket</span></div>
      {!c && !rules.length && <div className="err">There are no Events rules and no connector, so nothing reaches the function and event alerts will not fire. Real-time capture is off or this is not the home region.</div>}
      {c && <div className="mute">Audit connector {c.id ? <a href={consoleLink("conn", c.id, st.deployment?.region)} target="_blank" rel="noreferrer">open ↗</a> : null}: reads the {c.source} and passes on only entries whose <code>data.eventName</code> is one of {(c.event_names || []).length} names, batched about every {c.batch_seconds}s.</div>}
      {c && c.filter && <Expander label={`Audit filter (${(c.event_names || []).length} events)`}><pre className="code">{c.filter}</pre></Expander>}
      {rules.length > 0 && <Expander label={`Events rule${rules.length > 1 ? "s" : ""}: ${rules.map((r) => r.name).join(", ")} (${rules.reduce((n, r) => n + (r.event_types || []).length, 0)} event types)`}>
        {rules.map((r) => <div key={r.id}><a href={consoleLink("rule", r.id, st.deployment?.region)} target="_blank" rel="noreferrer">{r.name} ↗</a> <CopyId id={r.id} />
          <ul className="evl">{(r.event_types || []).map((e) => <li key={e}><code>{e}</code></li>)}</ul></div>)}</Expander>}
      {st.deployment && !rules.length && c && <div className="mute">No Events rules are deployed; every event arrives through the Audit connector.</div>}
      {c?.unverified && <div className="mute">The live Connector Hub filter could not be verified.</div>}
      <div><b>Last batch</b> {ev ? <span>{when(ev.at)} ({ago(ev.at)}) · received {ev.received}, relevant {ev.relevant}, activity recorded {ev.activity_recorded}, Audit-log alerts {ev.audit_alerts}</span> : <span className="mute">none recorded yet. If the connector is active this fills in within a few minutes.</span>}</div>
      {ev && Object.keys(ev.types || {}).length > 0 && <div className="mute">Changes recorded by type: {Object.entries(ev.types).map(([t, v]) => `${nice(t)} ${v.changed ?? 0}`).join(", ")}</div>}
      {ev && ev.errors.length > 0 && <div className="err">Errors in the last batch: {ev.errors.join("; ")}</div>}
      {ev && Object.entries(ev.types || {}).filter(([, v]) => v.skipped).map(([t, v]) => <div key={t} className="err">{nice(t)} was skipped in the last batch: {v.skipped}</div>)}
      <Disclosure label="How does it know which resource an event is about?"><HowItWorks capture={capture} /></Disclosure>
    </div>
  );
}
function HowItWorks({ capture }) {
  return (
    <div>
      <ol className="how">
        <li>Events arrive two ways: one OCI Events rule that lists every event type, or the Audit log through Connector Hub, filtered to the exact event names listed above. Each message has an event type such as <code>com.oraclecloud.virtualnetwork.updatesecuritylist</code>: the service (<code>virtualnetwork</code>) and the operation (<code>updatesecuritylist</code>).</li>
        <li>The function has one table, shown below, that maps a service and operation to a resource type. <code>updatesecuritylist</code> means a security list, <code>updatenetworksecuritygroup</code> means a network security group. Reads, failed calls and anything not in the table are ignored.</li>
        <li>The resource's OCID is taken from the entry. The function reads that one resource's current configuration and compares it with the copy saved last time. Every difference becomes a change record, with Previous and New values.</li>
        <li>Each change record is checked against your alerts (resource type, created / deleted / changed, fields). A match sends the email.</li>
      </ol>
      <div className="tblwrap"><ResizableTable layout="audit-services" className="fntbl"><thead><tr><th>Resource type</th><th>Audit service</th><th>Operations that trigger a check</th></tr></thead>
        <tbody>{Object.entries(capture || {}).map(([t, c]) => <tr key={t}><td><b>{nice(t)}</b></td><td className="mono">{c.service}</td><td>{c.events.map((e) => e.op).join(", ")}</td></tr>)}</tbody></ResizableTable></div>
      <div className="mute">Resource types not in this table are checked only by the scan.</div>
    </div>
  );
}
async function downloadCode(plugin) {
  const r = await adminApi("POST", "code", plugin ? { plugin } : {});
  const bytes = Uint8Array.from(atob(r.base64), (c) => c.charCodeAt(0));
  const url = URL.createObjectURL(new Blob([bytes], { type: r.mime }));
  const a = document.createElement("a"); a.href = url; a.download = r.filename; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function DownloadBtn({ plugin, label }) {
  const [err, setErr] = useState("");
  const load = async () => {
    setErr("");
    try { await downloadCode(plugin); } catch (e) { setErr(e.message); }
  };
  return <><ActionButton className="btn ghost sm" working="Downloading…" onClick={load}>{label || "Download code"}</ActionButton>{err && <span className="err"> {err}</span>}</>;
}
// Did this function start, complete, fail? Written by every invocation (guard/status.py), so a function that never reports back is visible.
function FnStatus({ f, st }) {
  const fs = (st?.function_status || {})[f.role];
  if (!fs) return null;
  const t = (r) => (r && r.at ? new Date(r.at).getTime() : 0);
  const [a, c, x] = [fs.started, fs.completed, fs.failed];
  const build = (c || a || x || {}).build;
  const unfinished = a && t(a) > Math.max(t(c), t(x));
  const age = unfinished ? (Date.now() - t(a)) / 1000 : 0;
  const hung = unfinished && age > (f.timeout_s || 300) + 60;
  const where = (r) => [r.region, r.resource_type, r.shard != null ? `shard ${r.shard}` : "", r.kind].filter(Boolean).join(" · ");
  if (!a && !c && !x) return <div className="mute fstat">No invocation recorded yet. Nothing has run since a build with this feature was deployed.</div>;
  return (
    <div className="fstat">
      <div><span className="ok">Last completed</span> {c ? <>{ago(c.at)} <span className="mute">({when(c.at)}{where(c) ? ` · ${where(c)}` : ""})</span></> : <span className="mute">never</span>}</div>
      {x && <div><span className={t(x) > t(c) ? "bad" : "mute"}>Most recent failure</span> {ago(x.at)} <span className="mute">{where(x)}</span></div>}
      {unfinished && <div className={hung ? "bad" : "mute"}>{hung ? "Started " + ago(a.at) + " and never reported back: it timed out or crashed (" + where(a) + ")." : "Running now, started " + ago(a.at) + "."}</div>}
      {build && <div className="mute">Build {build}{st?.build && build !== st.build ? ` (the Admin function runs ${st.build})` : ""}</div>}
      {(fs.recent_failures || []).length > 0 && <Expander label={`Recent failures (${fs.recent_failures.length})`}>
        {fs.recent_failures.map((r, i) => <div key={i} className="fail"><b>{when(r.at)}</b> <span className="mute">{where(r)}{r.run_id ? ` · run ${r.run_id}` : ""}</span><div><code>{r.error}</code></div>{r.trace && <Expander label="Details"><pre className="code">{r.trace}</pre></Expander>}</div>)}
      </Expander>}
    </div>
  );
}
function DeploymentBlock({ st, rules, funcRules, cfgWatches, evWatches }) {
  const fns = (st && st.functions) || [];
  const region = st?.deployment?.region;
  const nm = (r) => `${r.id} ${r.name || ""}${r.enabled === false || r.on === false ? " (off)" : ""}`;
  const list = (items) => <ul className="evl">{items.map((r) => <li key={r.id}>{nm(r)}{r.plugin ? <span className="mute"> · custom function <code>{r.plugin}</code></span> : null}</li>)}</ul>;
  const allRules = [...rules, ...funcRules];
  const uses = (f) => {
    if (f.role === "orchestrator") return <div className="mute">Starts every scan for all {allRules.length} rules and {cfgWatches.length} change alerts.</div>;
    if (f.role === "worker") return <>
      <Expander label={`Evaluates ${allRules.length} rule${allRules.length === 1 ? "" : "s"}`}>{list(allRules)}</Expander>
      <Expander label={`Records changes for ${cfgWatches.length} change alert${cfgWatches.length === 1 ? "" : "s"} (found by the scan)`}>{list(cfgWatches)}</Expander></>;
    if (f.role === "event") return <Expander label={`Handles ${evWatches.length} event alert${evWatches.length === 1 ? "" : "s"}`}>{list(evWatches)}</Expander>;
    return null;
  };
  return (
    <Expander label="Deployment: where things are saved, schedule and functions">
      <RunStrip st={st} />
      <Where locs={st?.locations} keys={["config", "findings", "history", "audit"]} />
      <Expander label={`Functions (${fns.length})`}>
        <div className="mute">Each function is deployed once{region ? ` in ${region}` : ""} and serves every region: scans reach other regions through their API endpoints, so there is no function per region or per rule.{!fns.length && " Function details come from deployment.json (written by Terraform): re-apply the stack to add it."}</div>
        {fns.map((f) => (
          <div key={f.name} className="fnrow">
            <div><b>{f.name}</b> <span className="mute">{f.role} · {f.memory_mb} MB · {f.timeout_s}s</span> <DownloadBtn /></div>
            <div>{f.id ? <CopyId id={f.id} name={f.name} /> : null}</div>
            <div className="mute">{f.does}. Started by: {f.trigger}.</div>
            <FnStatus f={f} st={st} />
            {uses(f)}
          </div>))}
      </Expander>
    </Expander>
  );
}
function Disclosure({ label, children, onOpen }) {
  const [open, setOpen] = useState(false);
  return <div className="xp"><button type="button" className="xpb" aria-expanded={open} onClick={() => { setOpen(!open); if (!open && onOpen) onOpen(); }}><span className="xps" aria-hidden="true">{open ? "−" : "+"}</span> {label}</button>{open && <div className="xpc">{children}</div>}</div>;
}
function RunLog({ rule }) {
  const [d, setD] = useState(null), [err, setErr] = useState("");
  const load = async () => {
    try {
      setD(await adminApi("GET", `customlog?rule=${encodeURIComponent(rule)}`));
      setErr("");
    } catch (e) { setErr(e.message); }
  };
  useEffect(() => { load(); }, [rule]);
  if (!d && !err) return <Pending>Loading recent runs…</Pending>;
  return <div>
    <ActionButton className="btn ghost sm" working="Refreshing…" onClick={load}>Refresh</ActionButton>
    {err && <div className="err">{err}</div>}
    {d?.note && <div className="mute rdesc">{d.note}</div>}
    {d?.records.map((x, i) => <div key={i} className="runrec">
      <div><b className={x.outcome === "ok" ? "" : "err"}>{x.outcome === "ok" ? "Ran" : "Failed"}</b> {x.at} · {x.region} · run {x.run_id} · {x.seconds}s</div>
      <div className="mute">Triggered by: {x.trigger} · {x.compartments} compartment(s)</div>
      {x.error && <div className="err">{x.error}</div>}
      {x.outcome === "ok" && <div className="mute">Your code returned {x.findings_returned} finding(s), {x.new_findings} new. {x.email}</div>}
      {(x.calls || []).map((c, j) => <div key={j} className="mute">Call {j + 1}: {c.ok ? "ok" : "failed"}{c.stage ? ` while ${c.stage}` : ""}, {c.seconds}s, {c.compartments} compartment(s){c.error ? ` — ${c.error}` : ""}
        {(c.function_log || []).length > 0 && <pre className="def">{c.function_log.join("\n")}</pre>}
        {c.output && <pre className="def">{"Printed by your code:\n" + c.output}</pre>}</div>)}
    </div>)}
  </div>;
}
function Checks({ data }) {
  if (!data) return <Pending>Checking…</Pending>;
  if (data.error) return <div className="err">{data.error}</div>;
  return <ul className="checks2">{data.checks.map((c, i) => <li key={i} className={c.ok === true ? "ok" : c.ok === false ? "bad" : "info"}><span>{c.ok === true ? "✓" : c.ok === false ? "✗" : "•"}</span> {c.text}</li>)}</ul>;
}
const shortEvent = (e) => e.split(".").pop();
const consoleLink = (kind, id, region) => id ? `https://cloud.oracle.com/${kind === "rule" ? "events/rules" : "connector-hub/service-connectors"}/${id}?region=${region || ""}` : null;
function Expander({ label, children, start = false, className = "" }) {
  const [open, setOpen] = useState(start);
  return <div className={`xp ${className}`}><button type="button" className="xpb" onClick={() => setOpen(!open)} aria-expanded={open}><span className="xps" aria-hidden="true">{open ? "−" : "+"}</span> {label}</button>{open && <div className="xpc">{children}</div>}</div>;
}
// How one event is delivered, as plain text (no links here: the rule and connector are linked once, in the Events strip).
function deliveryOf(ev, st) {
  const rules = st?.event_rules || [], conn = st?.connector;
  if (ev.event_type && rules.some((r) => (r.event_types || []).includes(ev.event_type))) return { via: "Events rule", code: ev.event_type };
  const name = ev.audit_event_name;
  if (conn?.unverified) return { via: "delivery unverified", code: ev.event_type || `data.eventName='${name}'` };
  if (name && conn && (conn.event_names || []).includes(name)) return { via: "Audit log", code: `data.eventName='${name}'` };
  return { via: st?.deployment ? "not delivered" : "unknown", code: ev.event_type || `data.eventName='${name}'`, bad: !!st?.deployment };
}
function EventLine({ label, ev, st }) {
  const d = deliveryOf(ev, st);
  return <li className={d.bad ? "bad" : ""}>{label && <span>{label}</span>} <span className="mute">{d.via}</span> <code>{d.code}</code>{d.bad && <div className="err">Not delivered: add it in Terraform (extra_event_types or extra_audit_event_names).</div>}</li>;
}
function Monitors({ w, capture, st }) {
  const types = w.resource_types || [], ae = w.audit_events || [];
  const cap = capture || {};
  const cfg = (st?.locations || []).find((l) => l.key === "config");
  const stored = <div className="mute">Stored in <code>{st?.rules_file?.object || "rules.json"}</code>{cfg ? <> · bucket <code>{cfg.bucket}</code></> : null}</div>;
  if (ae.length) return (
    <div className="mon"><Expander label={`Audit events watched (${ae.length})`}>
      <ul className="evl">{ae.map((e) => <EventLine key={e} ev={{ audit_event_name: w.audit_event_name || shortEvent(e) }} label={w.audit_event_name || shortEvent(e)} st={st} />)}</ul>{stored}</Expander></div>);
  const rows = (types.length ? types : Object.keys(cap)).map((t) => ({ t, c: cap[t] }));
  const live = rows.filter((r) => r.c), scan = rows.filter((r) => !r.c);
  const n = live.reduce((a, r) => a + r.c.events.length, 0);
  return (
    <div className="mon"><Expander label={`${n} event${n === 1 ? "" : "s"} watched${scan.length ? ` · ${scan.length} type${scan.length === 1 ? "" : "s"} scan only` : ""}`}>
      {live.map(({ t, c }) => <div key={t}><b>{nice(t)}</b><ul className="evl">{c.events.map((e) => <EventLine key={e.op} ev={e} label={e.label} st={st} />)}</ul></div>)}
      {scan.length > 0 && <div className="mute">Scan only (no event, compared during scheduled scans or on Run now): {scan.map(({ t }) => nice(t)).join(", ")}</div>}
      {!types.length && <div className="mute">No resource types are chosen, so this alert covers every tracked type; only the ones above are real time.</div>}
      {stored}
    </Expander></div>);
}

// Dropdown of the whole compartment hierarchy: + opens the compartments below one, or type to search by name or path.
function CompartmentPicker({ value, onChange, onRoot, selectRootByDefault = true, accessibleLabel }) {
  const [d, setD] = useState(null), [err, setErr] = useState(""), [open, setOpen] = useState({}), [menu, setMenu] = useState(false), [q, setQ] = useState("");
  useEffect(() => { adminApi("GET", "compartments").then((x) => { setD(x); setOpen({ [x.root]: true }); onRoot?.(x.root); if (selectRootByDefault && !value) onChange(x.root); }).catch((e) => setErr(e.message)); }, []);
  if (err) return <div className="mute">Could not list compartments ({err}). You can enter a compartment OCID below. <input aria-label={accessibleLabel || "Compartment OCID"} style={{ width: "100%" }} value={value || ""} onChange={(e) => onChange(e.target.value.trim())} placeholder="ocid1.compartment… or the tenancy OCID" /></div>;
  if (!d) return <Pending>Loading compartments…</Pending>;
  const kids = {};
  d.compartments.forEach((c) => { (kids[c.parent_id || ""] = kids[c.parent_id || ""] || []).push(c); });
  const byId = Object.fromEntries(d.compartments.map((c) => [c.id, c]));
  const label = value === d.root ? "Tenancy root" : byId[value] ? byId[value].path : value ? value : "Choose a compartment";
  const choose = (id) => { onChange(id); setMenu(false); setQ(""); };
  const needle = q.trim().toLowerCase();
  const hits = needle ? d.compartments.filter((c) => (c.path || c.name).toLowerCase().includes(needle)).slice(0, 50) : [];
  const row = (c, depth) => {
    const sub = kids[c.id] || [];
    return (
      <div key={c.id}>
        <div className={"cpick" + (value === c.id ? " sel" : "")} style={{ paddingLeft: 6 + depth * 18 }}>
          {sub.length ? <button type="button" className="xps" aria-label={open[c.id] ? "collapse" : "expand"} onClick={() => setOpen({ ...open, [c.id]: !open[c.id] })}>{open[c.id] ? "−" : "+"}</button> : <span className="xps ph" />}
          <button type="button" className="cname" onClick={() => choose(c.id)}>{c.id === d.root ? "Tenancy root" : c.name}{value === c.id ? "  ✓" : ""}</button>
        </div>
        {open[c.id] && sub.map((k) => row(k, depth + 1))}
      </div>
    );
  };
  return (
    <div className="cdrop">
      <button type="button" className="cdbtn" aria-label={accessibleLabel ? `${accessibleLabel} · ${label}` : undefined} aria-haspopup="tree" aria-expanded={menu} onClick={() => setMenu(!menu)}><span>{label}</span><span>▾</span></button>
      {menu && <div className="cmenu">
        <input className="csearch" autoFocus placeholder="Search compartments…" value={q} onChange={(e) => setQ(e.target.value)} />
        <div className="ctree" role="tree">
          {needle
            ? (hits.length ? hits.map((c) => <div key={c.id} className={"cpick" + (value === c.id ? " sel" : "")}><button type="button" className="cname" onClick={() => choose(c.id)}>{c.path || c.name}{value === c.id ? "  ✓" : ""}</button></div>) : <div className="mute" style={{ padding: 8 }}>No compartment matches "{q}".</div>)
            : row({ id: d.root, name: "(root)" }, 0)}
        </div>
      </div>}
    </div>
  );
}

// Same rules the server applies (it checks again): only read / inspect, one simple statement per line.
const BLOCKED_FAMILIES = ["all-resources", "secret-family", "secrets", "secret-bundles"];
const policyBody = (line) => line.trim().replace(/^Allow[ \t]+any-user[ \t]+to[ \t]+/i, "");
function statementProblem(line) {
  const t = policyBody(line);
  if (!t) return "";
  const first = t.split(/\s+/)[0].toLowerCase();
  if (first === "allow") return 'Use "Allow any-user to" or start with read or inspect. The policy is scoped to the custom-check function.';
  if (first !== "read" && first !== "inspect") return `"${first}" is not allowed. Only read and inspect.`;
  const m = /^(inspect|read) ([a-z0-9-]+) in (tenancy|compartment (?:id )?[A-Za-z0-9._/-]+)$/.exec(t);
  if (!m) return "Use: read <resource family> in tenancy (or: in compartment <name>). No conditions.";
  if (BLOCKED_FAMILIES.includes(m[2])) return `${m[2]} cannot be granted to a custom check.`;
  return "";
}
const policyProblems = (text) => text.split("\n").map((l, i) => [i + 1, statementProblem(l)]).filter(([, p]) => p).map(([n, p]) => `Line ${n}: ${p}`);

// ---------------------------------------------------------------- custom checks (customer code)
// Customers upload a .py file to the custom bucket. Nothing runs until someone authorizes that exact file (its SHA-256) here;
// that writes one entry to custom_checks in the rules file, which is all this screen can write.
function PendingCheck({ item, reload, dirty }) {
  const [source, setSource] = useState(null);
  const [error, setError] = useState("");
  const review = async () => {
    try {
      const result = await adminApi("GET", "custom-source?file=" + encodeURIComponent(item.file));
      if (result.sha256 !== item.sha256) throw new Error("The submission changed. Reload this page.");
      setSource(result.code);
    } catch (e) { setError(e.message); }
  };
  const decide = async (action) => {
    try {
      await adminApi("POST", "custom", { action, file: item.file, sha256: item.sha256 });
      await reload();
    } catch (e) { setError(e.message); }
  };
  return <div><b>{item.request.name}</b> · Submitted by {item.submitted_by}
    {source === null ? <ActionButton onClick={review}>Review submission</ActionButton> : <>
      <pre>{source}</pre><pre>{JSON.stringify(item.request, null, 2)}</pre>
      <ActionButton disabled={dirty} onClick={() => decide("approve")}>Approve version</ActionButton>
      <ActionButton disabled={dirty} onClick={() => decide("reject")}>Reject version</ActionButton></>}
    {error && <p role="alert">{error}</p>}</div>;
}

function CustomChecks({ checks, rules, onUpdate, dirty, pending, reload }) {
  const rulesByCheck = new Map();
  for (const rule of rules) {
    if (!rulesByCheck.has(rule.plugin)) rulesByCheck.set(rule.plugin, []);
    rulesByCheck.get(rule.plugin).push(rule);
  }
  return (
    <Expander className="team-checks" label={<>Checks written by your team <span className="cnt">{checks.length}</span></>}>
      <p className="team-checks-intro">Python checks supplied by contributors or written by your team.</p>
      {pending.map(item => <PendingCheck key={item.file} item={item} reload={reload} dirty={dirty} />)}
      {checks.length === 0 ? <p className="team-checks-empty">Your team hasn’t added any checks yet.</p> :
        <div className="tblwrap"><ResizableTable layout="team-checks" className="fntbl" aria-label="Checks written by your team"><thead><tr><th scope="col">Check</th><th scope="col">Rules using it</th><th scope="col">File version</th><th scope="col">IAM policies</th><th scope="col">Approved by</th></tr></thead><tbody>
          {checks.map((c) => <tr key={c.name}><td><b>{c.name}</b>{c.description && <div className="mute">{c.description}</div>}</td>
            <td>{rulesByCheck.has(c.name) ? <ul className="check-rule-list">{rulesByCheck.get(c.name).map((r) =>
              <li key={r.id}><b>{r.id}</b>{r.name && r.name !== r.id && <> · {r.name}</>}{r.enabled === false && <span className="mute"> (disabled)</span>}</li>)}</ul> : <span className="mute">No rules yet</span>}</td>
            <td><code title={c.sha256}>{c.file}</code><div><button className="btn ghost sm" disabled={dirty} onClick={() => onUpdate(c)}>Upload new version</button></div></td>
            <td>{c.policy?.statements?.length ? <div className="mute">{c.policy.statements.map((x, i) => <div key={i}><code>{x}</code></div>)}</div> : <span className="mute">None added</span>}</td>
            <td>{c.approved_by || <span className="mute">Unknown</span>}{c.approved_at && <time className="mute" dateTime={c.approved_at}>{new Date(c.approved_at).toLocaleString()}</time>}</td></tr>)}
        </tbody></ResizableTable></div>}
    </Expander>
  );
}

// ---------------------------------------------------------------- rows
// One line per rule or alert: + / −, a green (on) or red (off) dot, the id, the name and the severity. The details open under it.
function RuleRow({ id, name, kind, sev, on, onToggle, toggleTitle, Badge, children, disabled }) {
  const [open, setOpen] = useState(false);
  return (
    <div className={"rrow" + (on ? "" : " off") + (open ? " open" : "")}>
      <div className="rrh" onClick={() => setOpen(!open)} role="button" tabIndex={0} aria-expanded={open}
        onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), setOpen(!open))}>
        <span className="xps">{open ? "−" : "+"}</span>
        <span className={"dot " + (on ? "on" : "offd")} title={on ? "On" : "Off"} />
        <b className="rid">{id}</b>
        <span className="rname">{name || id}</span>
        {kind && <span className={`kind${kind === "User-created rule" ? " user-rule" : ""}`}>{kind}</span>}
        {sev && <Badge v={sev} />}
        <span className="sp" />
        <span onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
          <Toggle on={on} set={onToggle} disabled={disabled} title={toggleTitle || (on ? "Turn this off" : "Turn this on")} /></span>
      </div>
      {open && <div className="rrbody">{children}</div>}
    </div>
  );
}

// ---------------------------------------------------------------- cards
function ScanButton({ onRun, enabled, canRun, name, description }) {
  const [result, setResult] = useState(null);
  const run = async () => {
    setResult(null);
    try {
      const response = await onRun();
      setResult({ message: response.note || "Scan started." });
    } catch (e) {
      setResult({ message: e.message, error: true });
    }
  };
  return <>
    <ActionButton className="btn ghost" working="Starting…" disabled={!enabled || !canRun} onClick={run}
      title={!canRun ? "Save your changes or wait for the current scan" : !enabled ? `Turn the ${name} on first` : description}>Scan now</ActionButton>
    {result && <span role={result.error ? "alert" : "status"} className={result.error ? "err" : "mute"}>{result.message}</span>}
  </>;
}

function RuleCard({ r, fn, userCreated, onEdit, onDelete, onToggle, onRun, canRun }) {
  const { Badge } = useUI();
  const obpTitle = r.id.startsWith("OBP-") && /^OBP[- ](\d+\.\d+)\s*[·–-]\s*(.+)/i.exec(r.name || "");
  return (
    <RuleRow id={obpTitle?.[1] ? "OBP-"+obpTitle[1] : r.id} name={obpTitle ? obpTitle[2] : r.name} kind={r.id.startsWith("CIS-") && r.categories?.includes("NIST 800-53") ? "CIS / NIST" : r.id.startsWith("NIST-") ? "NIST" : r.id.startsWith("OBP-") ? "OBP" : userCreated ? "User-created rule" : r.plugin ? null : "Rule"} sev={r.severity} on={r.enabled !== false} onToggle={onToggle} Badge={Badge}>
      {r.description && <div className="mute rdesc">{r.description}</div>}
      <div className="mute">{ruleSummary(r)}</div>
      {r.plugin && !/^(CIS|OBP|HRA)-/.test(r.id) && r.plugin !== "required_tags" && <div className="mute rdesc">Input passed to the function (ctx.settings): <code>{JSON.stringify(r.settings || {})}</code></div>}
      {r.plugin && <div className="mute rdesc">Runs the function <b>{r.plugin}</b>{fn ? ` (${fn.kind})` : ""}{fn?.description ? `: ${fn.description}` : ""}</div>}
      <Disclosure label="Show definition"><pre className="def"><OcidText value={JSON.stringify(r, null, 2)} /></pre></Disclosure>
      <Disclosure label="Test before enabling"><RuleTest api={adminApi} buildRule={() => r} testKey={JSON.stringify(r)} /></Disclosure>
      {r.plugin && r.plugin !== "required_tags" && <Disclosure label="Recent runs (what triggered it, what failed)"><RunLog rule={r.id} /></Disclosure>}
      <div className="rb"><button className="btn ghost" onClick={onEdit}>Edit</button>
        {r.plugin && <DownloadBtn plugin={r.plugin} label="Download code" />}
        {onRun && <ScanButton onRun={onRun} enabled={r.enabled !== false} canRun={canRun} name="rule" description="Scan the whole tenancy with this rule now" />}
        {!r.plugin && !r.id.startsWith("CIS-") && <button className="btn ghost danger" onClick={onDelete}>Delete</button>}</div>
    </RuleRow>
  );
}
function PrivilegedCheckDetails({check, configured, schedule}) {
  const [priority, setPriority] = useState(check.priority);
  const [savedPriority, setSavedPriority] = useState(check.priority);
  const [savingPriority, setSavingPriority] = useState(false);
  const [priorityMessage, setPriorityMessage] = useState("");
  const [result, setResult] = useState(null), [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    adminApi("GET", "pa-check?rule=" + encodeURIComponent(check.id)).then(data => {
      if (active) {
        setResult(data);
        setPriority(data.priority);
        setSavedPriority(data.priority);
      }
    }).catch(e => { if (active) setError(e.message); });
    return () => { active = false; };
  }, [check.id]);
  const cadence = check.cadence.startsWith("Daily") && schedule?.cron === "0 20 * * *"
    ? check.cadence + " · 8 PM CT" : check.cadence;
  async function savePriority(event) {
    event.preventDefault();
    setPriorityMessage("");
    setSavingPriority(true);
    try {
      const saved = await adminApi("POST", "pa-check", {rule: check.id, priority});
      setSavedPriority(saved.priority);
      setPriorityMessage("Priority saved.");
    } catch (e) {
      setPriorityMessage(e.message);
    } finally {
      setSavingPriority(false);
    }
  }
  return <>
    <dl className="scan-error-triage"><dt>What it checks</dt><dd>{check.scope}</dd>
      <dt>How it checks</dt><dd>{check.method}</dd><dt>When it runs</dt><dd>{cadence}</dd>
      {configured && <><dt>Configuration</dt><dd>{configured.enabled === false ? "Disabled" : "Enabled"}</dd></>}
    </dl>
    <form className="scope" onSubmit={savePriority}>
      <label>Priority <select value={priority || ""} onChange={e=>setPriority(e.target.value)} disabled={!result || savingPriority}>
        {SEVS.filter(level=>level !== "INFO").map(level=><option key={level} value={level}>{level[0]+level.slice(1).toLowerCase()}</option>)}
      </select></label>
      <button className="btn" type="submit" disabled={!result || savingPriority || priority===savedPriority}>{savingPriority ? "Saving…" : "Save priority"}</button>
      {priorityMessage && <span role="status">{priorityMessage}</span>}
    </form>
    {configured && <Disclosure label="Recent runs"><RunLog rule={check.id}/></Disclosure>}
    {error && <p role="alert" className="err">{error}</p>}
    {!error && !result && <Pending>Loading check details…</Pending>}
    {result && <>
      {result.checked_at && <p className="mute">Last inventory updated {new Date(result.checked_at).toLocaleString()}</p>}
      <Disclosure label={"Matching items (" + result.total.toLocaleString() + ")"}>
        {result.total === 0 ? <p>No matching items.</p> : <ul>{result.items.map(item =>
          <li key={item.id}><OcidText value={item.name}/> · {item.kind}{item.region ? " · " + item.region : ""}</li>)}</ul>}
        {result.total > result.items.length && <p>Showing {result.items.length} of {result.total}. Open Privileged Access for the full list.</p>}
      </Disclosure>
      <Disclosure label="Source code">
        {result.code.map(fn => <details key={fn.name}><summary><code>{fn.name}</code></summary><pre className="def">{fn.text}</pre></details>)}
      </Disclosure>
    </>}
  </>;
}

function WatchCard({ w, event, capture, st, info, onEdit, onDelete, onToggle, onRun, canRun, onExplain }) {
  const { Badge } = useUI();
  const [why, setWhy] = useState(null);
  return (
    <RuleRow id={w.id} name={w.name} kind={event ? "Event alert" : "Change alert"} sev={w.severity || "MEDIUM"} on={w.enabled !== false} onToggle={onToggle} Badge={Badge}
      toggleTitle={w.enabled === false ? "Send this alert" : "Turn this alert off (changes are still recorded)"}>
      {w.description && <div className="mute rdesc">{w.description}</div>}
      <div className="mute">Alerts when {watchSentence(w)}</div>
      <Monitors w={w} capture={capture} st={st} />
      <div className="mute">{info ? <>Last matched {ago(info.matched_at)}{info.resource ? ` (${info.resource})` : ""} · {info.emailed ? "email sent" : "no email sent"}</> : "Has not matched since match records were introduced"}</div>
      <Disclosure label="Why didn't it fire?" onOpen={() => { setWhy(null); onExplain && onExplain(w.id).then(setWhy).catch((e) => setWhy({ error: e.message })); }}><Checks data={why} /></Disclosure>
      <Disclosure label="Show definition"><pre className="def"><OcidText value={JSON.stringify(w, null, 2)} /></pre></Disclosure>
      <div className="rb"><button className="btn ghost" onClick={onEdit}>Edit</button>
        {onRun && !event && <ScanButton onRun={onRun} enabled={w.enabled !== false} canRun={canRun} name="alert" description="Check these resources for changes now" />}
        <button className="btn ghost danger" onClick={onDelete}>Delete</button></div>
    </RuleRow>
  );
}

function AuditActivity({ open, setOpen, refreshKey, onRefresh }) {
  const [st, setSt] = useState({ loading: true, data: null, err: "" });
  const [draftUser, setDraftUser] = useState("");
  const [user, setUser] = useState("");
  useEffect(() => {
    if (!open) return;
    let live = true; setSt((s) => ({ ...s, loading: true }));
    adminApi("GET", `audit${user ? `?user=${encodeURIComponent(user)}` : ""}`).then((d) => live && setSt({ loading: false, data: d, err: "" })).catch((e) => live && setSt({ loading: false, data: null, err: e.message }));
    return () => { live = false; };
  }, [open, refreshKey, user]);
  return <div id="audit-sec"><Section title="Admin activity" count="" hint="Admin actions and recorded NoSQL changes" open={open} setOpen={setOpen}
    actions={<ActionButton className="btn ghost" pending={st.loading} working="Refreshing…" onClick={() => {
      setSt((s) => ({ ...s, loading: true }));
      onRefresh();
    }}>Refresh</ActionButton>}>
    <form className="row" onSubmit={(e) => { e.preventDefault(); setUser(draftUser.trim()); }}>
      <label>Filter by user <input value={draftUser} onChange={(e) => setDraftUser(e.target.value)} placeholder="Email or user name" /></label>
      <button type="submit" className="btn ghost">Filter</button>
      {user && <button type="button" className="btn ghost" onClick={() => { setUser(""); setDraftUser(""); }}>Clear filter</button>}
    </form>
    <AuditTrail st={st} />
  </Section></div>;
}

function AuditTrail({ st }) {
  if (st.loading && !st.data) return <div className="mute">Loading admin activity…</div>;
  if (st.err) return <div className="err">{st.err}</div>;
  const d = st.data;
  if (!d.enabled) return <div className="notice">{d.note}</div>;
  const line = (c) => `${c.op} ${c.kind} ${c.id}${c.fields ? ` (${c.fields.join(", ")})` : ""}`;
  return (
    <div>
      <div className="mute">{d.table_audit_bucket && <>NoSQL change records are kept in the write-once bucket <code>{d.table_audit_bucket}</code>. </>}{d.total} record{d.total === 1 ? "" : "s"}{d.total > d.records.length ? `, newest ${d.records.length} shown` : ""}.</div>
      {!d.records.length ? <div className="card mute">No changes have been saved yet.</div> :
        <ResizableTable layout="admin-audit" className="dt"><thead><tr><th>When</th><th>Who</th><th>What</th><th>From</th></tr></thead><tbody>
          {d.records.map((r) => <tr key={r.id}><td>{new Date(r.at).toLocaleString()}</td><td>{r.by}</td>
            <td><b>{{ suppress: "Suppressed a finding", unsuppress: "Removed a suppression", resolve: "Marked a finding resolved", reopen: "Reopened a finding by hand", clear: "Cleared a finding status", "finding-ownership": "Updated finding tracker", "resource-tracker": "Updated resource tracker", "updated Activity ignore list": "Updated Activity field suppressions", "run rule": `Scanned rule ${r.rule_id || ""} now`, "run all": "Ran every rule and alert now", save: "Saved" }[r.action] || r.action || "Saved"}</b>{r.changes.length === 0 && r.action === "save" && <span className="mute"> (no rule changes)</span>}
              <details><summary>{r.changes.length} change{r.changes.length === 1 ? "" : "s"}: {r.changes.slice(0, 3).map(line).join("; ")}{r.changes.length > 3 ? "…" : ""}</summary>
                {r.changes.map((c, i) => <div key={i} className="chg"><b>{c.table ? `${c.op} · ${c.table} · ${c.region}` : line(c)}</b>
                  {c.kind === "row" && <div className="mute">Row <OcidText value={c.id} />{c.segment ? ` · segment ${c.segment}` : ""}</div>}
                  {c.before !== undefined && <pre>Before: <OcidText value={JSON.stringify(c.before, null, 1)} /></pre>}{c.after !== undefined && <pre>After: <OcidText value={JSON.stringify(c.after, null, 1)} /></pre>}</div>)}
                <div className="mute">Record {r.id}</div></details></td>
            <td>{[r.source, r.source_ip].filter(Boolean).join(" · ") || "—"}</td></tr>)}</tbody></ResizableTable>}
    </div>
  );
}

// ---------------------------------------------------------------- the screen
export default function Admin({ Badge, Drawer, category, categoryLabel, onCategoryRules, reportJob }) {
  const [state, setState] = useState("loading"), [err, setErr] = useState("");
  const [data, setData] = useState(null), [doc, setDoc] = useState(null), [errors, setErrors] = useState([]), [msg, setMsg] = useState(""), [warn, setWarn] = useState("");
  const [edit, setEdit] = useState(null), [guide, setGuide] = useState(false), [addAudit, setAddAudit] = useState(false);
  const [configFilters, setConfigFilters] = useState(DEFAULT_FILTERS);
  const [eventFilters, setEventFilters] = useState(DEFAULT_FILTERS);
  const [functionFilters, setFunctionFilters] = useState(DEFAULT_FILTERS);
  const [saving, setSaving] = useState(false), [review, setReview] = useState(false), [auditKey, setAuditKey] = useState(0);
  const [open, setOpen] = useState({ list: false, events: false, funcs: false, audit: false }), [st, setSt] = useState(null), [stErr, setStErr] = useState("");
  const expired = () => setState("expired");
  const load = async () => {
    setErr("");
    try { const r = await adminApi("GET", "rules"); setData(r); setDoc(clone(r.doc)); setState("ready"); setErrors([]); return true; }
    catch (e) { if (e.status === 401) expired(); else { setErr(e.message); setState("error"); } return false; }
  };
  const loadStatus = () => adminApi("GET", "status").then((x) => { setSt(x); setStErr(""); }).catch((e) => { if (e.status !== 401) setStErr(e.message); });
  const loadPage = () => load().then((ok) => ok && loadStatus());
  useEffect(() => { loadPage(); }, []);
  useEffect(() => {
    if (data?.doc) onCategoryRules([...data.doc.rules, ...(data.doc.change_tracking?.watch || [])]);
  }, [data, onCategoryRules]);
  const scanBusy = !!st?.run_active || st?.last_full_run?.retry_429?.phase === "recovering";
  useEffect(() => { if (!scanBusy) return; const t = setInterval(loadStatus, 20000); return () => clearInterval(t); }, [scanBusy]);
  const dirty = doc && data && stable(doc) !== stable(data.doc);
  const changes = dirty ? diffDocs(data.doc, doc) : [];
  useEffect(() => { const h = (e) => { if (dirty) { e.preventDefault(); e.returnValue = ""; } }; window.addEventListener("beforeunload", h); return () => window.removeEventListener("beforeunload", h); }, [dirty]);

  if (state === "loading") return <div className="card loadbox"><Pending size={22}>Loading rules…</Pending></div>;
  if (state === "expired" || state === "reloading") return <div className="card setup"><h2>Session expired</h2><p>Your sign-in has timed out. Reload the page to sign in again.{dirty && " Your unsaved edits will be lost, so copy anything you need first."}</p><ActionButton className="btn" pending={state === "reloading"} working="Reloading…" onClick={() => { setState("reloading"); window.location.reload(); }}>Reload and sign in</ActionButton></div>;
  if (state === "error") return <div className="card"><div className="err">{err}</div><div className="row"><ActionButton className="btn" working="Retrying…" onClick={loadPage}>Retry</ActionButton></div></div>;

  const catalog = data.catalog, all = doc.rules;
  // CIS controls replace the static configuration rules, so they are listed with them, not with team functions.
  const isConfig = (r) => !r.plugin || /^(CIS|OBP|NIST)-/.test(r.id);
  const rules = all.filter(isConfig);
  const highRisk = catalog.privileged_access || [];
  const funcRules = all.filter((r) => !isConfig(r) && !(/^(PA|HRA)-/.test(r.id)));
  const teamChecks = doc.custom_checks || [];
  const watches = doc.change_tracking?.watch || [], evTypes = catalog.event_types || [];
  const cfgWatches = watches.filter((w) => !isEventWatch(w, evTypes)), evWatches = watches.filter((w) => isEventWatch(w, evTypes));
  const setRules = (r) => setDoc({ ...doc, rules: r });
  const putWatches = (list, types = []) => {
    const next = { enabled: true, ...(doc.change_tracking || {}), watch: list };
    if (next.resource_types && next.resource_types.length) {
      const miss = types.filter((t) => !next.resource_types.includes(t));
      if (miss.length) { next.resource_types = [...next.resource_types, ...miss]; setMsg(`Also started tracking ${miss.map(nice).join(", ")}, which this alert needs.`); }
    }
    setDoc({ ...doc, change_tracking: next });
  };
  const upsert = (r, isNew, old) => { setRules(isNew ? [...all, r] : all.map((x) => (x.id === old ? r : x))); setOpen((o) => ({ ...o, [isConfig(r) ? "list" : "funcs"]: true })); };
  const configCount = rules.length + cfgWatches.length;
  const items = open.list ? filterRules([...rules.map((r) => ({ id: r.id, r })), ...cfgWatches.map((w) => ({ id: w.id, w }))], { ...configFilters, category }) : [];
  const evItems = open.events ? filterRules(evWatches.map((w) => ({ id: w.id, w })), { ...eventFilters, category }) : [];
  const fnItems = open.funcs ? filterRules(funcRules.map((r) => ({ id: r.id, r })), { ...functionFilters, category }) : [];
  const explain = (id) => adminApi("POST", "status-explain", { id });
  const watchActions = (x) => ({
    capture: catalog.event_capture, st, info: (st?.alerts || {})[x.id], onExplain: explain,
    onEdit: () => setEdit({ kind: "watch", rule: x.w, old: x.id, mode: isEventWatch(x.w, evTypes) ? "event" : "config" }),
    onToggle: (on) => putWatches(watches.map((y) => (y.id === x.id ? { ...y, enabled: on } : y))),
    onRun: () => adminApi("POST", "run", { watch_id: x.id }), canRun: !dirty && !st?.run_active,
    onDelete: () => window.confirm(`Delete alert ${x.id}?`) && putWatches(watches.filter((y) => y.id !== x.id)),
  });
  const runEverything = async () => {
    if (!window.confirm("Run every rule and change alert now? This is the same full run the schedule starts, and it sends the usual notifications.")) return;
    setMsg(""); setErrors([]);
    try {
      const x = await adminApi("POST", "run", { all: true });
      setMsg(x.note || "A full run has started.");
      setAuditKey((k) => k + 1);
      await new Promise((resolve) => setTimeout(resolve, 4000));
      await loadStatus();
    }
    catch (e) { if (e.status === 401) expired(); else setErrors([e.message]); }
  };
  const save = async () => {
    setSaving(true); setErrors([]); setMsg(""); setWarn("");
    try {
      const r = await adminApi("PUT", "rules", { doc, etag: data.etag });
      setData({ ...data, doc: clone(doc), etag: r.etag }); setMsg("Settings saved."); setReview(false); setAuditKey((k) => k + 1);
      if (r.audited === false) setWarn("The rules were saved, but the audit record could not be written. Check the audit bucket and the admin policy, then tell your administrator.");
    }
    catch (e) { setErrors(e.errors || [e.message]); if (e.status === 401) expired(); } finally { setSaving(false); }
  };
  const ruleActions = (r) => ({
    onEdit: () => setEdit({ kind: r.plugin ? "plugin" : "resource", rule: r, old: r.id }),
    onDelete: () => window.confirm(`Delete rule ${r.id}? Existing findings for it will show as resolved after the next scan.`) && setRules(all.filter((x) => x.id !== r.id)),
    onToggle: (on) => setRules(all.map((x) => (x.id === r.id ? { ...x, enabled: on } : x))),
    onRun: () => adminApi("POST", "run", { rule_id: r.id }),
    canRun: !dirty && !st?.run_active,
  });

  return (<UI.Provider value={{ Badge, Drawer }}>
    <div className="adminbar"><AuditReport job={reportJob} category={category} categoryLabel={categoryLabel} /></div>
    <ScanOverview status={st} error={stErr} dirty={dirty} onRun={runEverything} onRefresh={loadStatus} />
    {catalog.audit_alert_setup && <AuditCoverage api={adminApi} />}
    {msg && <div className="okmsg">{msg}</div>}
    {warn && <div className="err">{warn}</div>}
    {errors.length > 0 && <div className="err"><b>Not saved:</b><ul>{errors.map((e, i) => <li key={i}>{e}</li>)}</ul></div>}

    <Section title="Advisory rules" count={advisoryRules.length} hint="Choose which OCI recommendations appear in Cloud Advisor" open={open.advisor} setOpen={v=>setOpen({...open,advisor:v})}>
      {open.advisor && <AdvisoryRules api={adminApi} RuleRow={RuleRow}/>}
    </Section>
    <Section title="Configuration" count={configCount}
      hint="rules that check how resources are set up, and alerts for scanned changes"
      open={open.list} setOpen={(v) => setOpen({ ...open, list: v })}>
      <StatusNote st={st} /><DeploymentBlock st={st} rules={rules} funcRules={funcRules} cfgWatches={cfgWatches} evWatches={evWatches} />
      {configCount > 0 && <RuleFilters value={configFilters} onChange={setConfigFilters} shown={items.length} total={configCount} />}
      <div className="rulelist">{items.map((x) => x.r
        ? <RuleCard key={"r" + x.id} r={x.r} {...ruleActions(x.r)} />
        : <WatchCard key={"w" + x.id} w={x.w} {...watchActions(x)} />)}
        {!items.length && <div className="card mute">{configCount ? "Nothing matches these filters." : "No configuration rules or change alerts yet."}</div>}</div>
    </Section>

    <Section title="Privileged Access" count={highRisk.length+(catalog.privileged_audit_rules || []).length} hint="Administrative access, policies and changes requiring review" open={open.risk} setOpen={v=>setOpen({...open,risk:v})}>
      <div className="rulelist">{highRisk.map(check =>
        <Disclosure key={check.id} label={check.id + " · " + check.name}>
          <PrivilegedCheckDetails check={check} configured={all.find(r=>r.id===check.id)} schedule={st?.schedule}/>
        </Disclosure>)}</div>
      <h3>Continuous Audit rules</h3>
      <div className="rulelist">{(catalog.privileged_audit_rules || []).map(rule =>
        <Disclosure key={rule.id} label={rule.id + " · " + rule.name}>
          <p>{rule.severity} · MITRE ATT&amp;CK {rule.technique}</p>
          <p>Evaluated when Compass receives a successful matching Audit event. A match appears in Anomaly Activity and raises a portal warning.</p>
          <p>Audit operations: {rule.operations.join(", ")}</p>
        </Disclosure>)}</div>
    </Section>
    <Section title="Events" count={evWatches.length} hint="alerts that fire as things happen (Audit log and event-driven), no scan needed" open={open.events} setOpen={(v) => setOpen({ ...open, events: v })}
      actions={catalog.audit_alert_setup && <button type="button" className="btn" disabled={!!dirty} title={dirty ? "Save or discard your edits first" : undefined} onClick={() => setAddAudit(true)}>+ New Audit event alert</button>}>
      <Expander label="How events reach the function (rule, connector, last batch)"><EventsStrip st={st} capture={catalog.event_capture} /></Expander>
      <div className="mute" style={{ margin: "8px 0" }}>Users, groups, IAM policies, security lists, network security groups, encryption keys, internet gateways, buckets, Autonomous Databases and Cloud Guard are captured within a minute or two of the change. These alerts have no Scan now.</div>
      {evWatches.length > 0 && <RuleFilters value={eventFilters} onChange={setEventFilters} shown={evItems.length} total={evWatches.length} />}
      <div className="rulelist">{evItems.map((x) => <WatchCard key={"e" + x.id} w={x.w} event {...watchActions(x)} />)}
        {!evItems.length && <div className="card mute">{evWatches.length ? "Nothing matches these filters." : "No event alerts in the rules file."}</div>}</div>
    </Section>

    <Section title="Function-based rules" count={funcRules.length} hint="Run built-in checks or Python checks contributed by your team" open={open.funcs} setOpen={(v) => setOpen({ ...open, funcs: v })}
      actions={<button className="btn" disabled={!!dirty} title={dirty ? "Save or discard your edits first" : undefined} onClick={() => setGuide(true)}>+ New function-based rule</button>}>
      {Object.keys(catalog.plugin_load_errors || {}).length > 0 && <div className="err"><b>These function files failed to load:</b><ul>{Object.entries(catalog.plugin_load_errors).map(([k, v]) => <li key={k}><code>{k}</code>: {v}</li>)}</ul></div>}
      <CustomChecks pending={doc.pending_custom_checks || []} reload={load} checks={teamChecks} rules={funcRules} dirty={dirty} onUpdate={setGuide} />
      {funcRules.length > 0 && <><div className="sublabel">Rules that run a function</div>
        <p className="function-rule-help mute">Open a rule to see its details or download its code. Switch it off to stop running the check for that rule.</p>
        <RuleFilters value={functionFilters} onChange={setFunctionFilters} shown={fnItems.length} total={funcRules.length} />
        <div className="rulelist">{fnItems.map(({ r }) => <RuleCard key={r.id} r={r} fn={catalog.plugins.find((p) => p.name === r.plugin)}
          userCreated={teamChecks.some((check) => check.name === r.plugin)} {...ruleActions(r)} />)}
          {!fnItems.length && <div className="card mute">Nothing matches these filters.</div>}</div></>}
    </Section>

    <AuditActivity open={open.audit} setOpen={(v) => setOpen({ ...open, audit: v })} refreshKey={auditKey} onRefresh={() => setAuditKey((k) => k + 1)} />

    {dirty && <div className="savebar"><span><b>{changes.length} unsaved change{changes.length === 1 ? "" : "s"}</b> — not yet saved to the bucket</span><span className="sp" />
      <button className="btn ghost" onClick={() => setDoc(clone(data.doc))}>Discard</button><button className="btn" onClick={() => setReview(true)}>Review &amp; save</button></div>}
    {review && <Drawer onClose={() => setReview(false)}><h2>Save to the config bucket?</h2><ul>{changes.map((c) => <li key={c}>{c}</li>)}</ul>
      <p className="mute">The file is validated first. Your name, the time and exactly what changed are written to the write-once admin activity record, and the bucket keeps every earlier version.</p>
      {errors.length > 0 && <div className="err"><ul>{errors.map((e, i) => <li key={i}>{e}</li>)}</ul></div>}
      <div className="row"><ActionButton className="btn" pending={saving} working="Saving…" onClick={save}>Save changes</ActionButton><button className="btn ghost" onClick={() => setReview(false)}>Back</button></div></Drawer>}
    {guide && <FunctionGuide ids={all.map((r) => r.id)} checks={teamChecks} existing={guide === true ? undefined : guide} dirty={dirty} onClose={() => setGuide(false)} onCreated={async (saved) => { setGuide(false); await load(); setMsg(saved.audited === false ? "Submission saved. The audit entry could not be written." : "Submission saved."); setAuditKey((key) => key + 1); }} />}
    {addAudit && <AuditEventEditor onClose={() => setAddAudit(false)} onAdded={async (saved) => {
      setAddAudit(false);
      if (await load()) {
        setMsg(saved.already_exists ? `Alert ${saved.id} already exists. Connector delivery was checked.` : `Added Audit alert ${saved.id}.`);
        if (saved.audited === false) setWarn("The alert was saved, but the Admin activity record could not be written.");
        setAuditKey((k) => k + 1);
        await loadStatus();
      }
    }} />}
    {edit && edit.kind !== "watch" && <RuleEditor initial={edit.rule} ids={all.map((r) => r.id)} isNew={edit.isNew} onCancel={() => setEdit(null)}
      onSave={(r) => { upsert(r, edit.isNew, edit.old); setEdit(null); }} />}
    {edit && edit.kind === "watch" && <WatchEditor initial={edit.rule} catalog={catalog} ids={watches.map((w) => w.id)} isNew={edit.isNew} mode={edit.mode} onCancel={() => setEdit(null)}
      onSave={(w) => { putWatches(edit.isNew ? [...watches, w] : watches.map((x) => (x.id === edit.old ? w : x)), w.resource_types || []); setOpen((o) => ({ ...o, [edit.mode === "event" ? "events" : "list"]: true })); setEdit(null); }} />}
  </UI.Provider>);
}

