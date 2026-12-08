import React, { useEffect, useId, useMemo, useRef, useState } from "react";
import { Pending } from "./ActionButton.jsx";
import { OcidText } from "./ResourceOcid.jsx";
import { ROOT_PATH, actorName, compartmentPath, eventChangeSummary, groupBursts, inCompartment,
  resourceLabel, timelineCategory, timelineCompartments, timelineTone, timelineEventDay, timelineRecords, timelineUserKey, timelineUsers } from "./timeline.js";

const dated = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
const eventTime = (time) => Number.isNaN(Date.parse(time)) ? "Time unavailable" : dated.format(new Date(time));
const clock = new Intl.DateTimeFormat(undefined, { timeStyle: "short" });
const day = new Intl.DateTimeFormat(undefined, { dateStyle: "medium" });
const PAGE = 50;

const ALL = "";
const UNSELECTED = "__choose__";
const scopeName = (path) => path === ROOT_PATH ? "Root" : path;

export function TimelinePicker({ label, value, options, onChange, disabled, searchPlaceholder }) {
  const id = useId();
  const trigger = useRef(null);
  const panel = useRef(null);
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState("");
  const terms = search.toLowerCase().trim().split(/\s+/).filter(Boolean);
  const matches = options.filter(({ label, keywords = "" }) =>
    terms.every((term) => `${label} ${keywords}`.toLowerCase().includes(term)));
  const current = options.find((option) => option.value === value)?.label;
  const close = () => {
    trigger.current?.focus();
    setOpen(false);
  };
  const choose = (option) => {
    close();
    onChange(option.value);
  };
  return <div className="timeline-picker" onBlur={(e) => {
    if (!e.currentTarget.contains(e.relatedTarget)) setOpen(false);
  }} onKeyDown={(e) => {
    if (!open) return;
    if (e.key === "Escape") {
      e.preventDefault();
      close();
    } else if (["ArrowDown", "ArrowUp"].includes(e.key)) {
      const rows = [...(panel.current?.querySelectorAll("button") || [])];
      if (!rows.length) return;
      e.preventDefault();
      const current = rows.indexOf(e.target);
      const next = e.key === "ArrowDown" ? current + 1 : current < 0 ? rows.length - 1 : current - 1;
      (rows[next] || panel.current.querySelector("input")).focus();
    }
  }}>
    <span id={`${id}-label`} className="timeline-picker-label">{label}</span>
    <button type="button" ref={trigger} className="timeline-picker-trigger" disabled={disabled}
      aria-expanded={open && !disabled} aria-controls={open && !disabled ? id : undefined}
      aria-labelledby={`${id}-label ${id}-value`}
      onClick={() => { setSearch(""); setOpen(!open); }}>
      <span id={`${id}-value`} title={current}>{current}</span><span className="timeline-picker-chevron" aria-hidden="true" />
    </button>
    {open && !disabled && <div id={id} ref={panel} className="timeline-picker-panel">
      <input type="search" autoFocus value={search} aria-label={`Search ${label.toLowerCase()} options`}
        placeholder={searchPlaceholder || `Search ${label.toLowerCase()}…`} onChange={(e) => setSearch(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter" && matches.length === 1) {
            e.preventDefault();
            choose(matches[0]);
          }
        }} />
      <ul>
        {matches.map((option) => <li key={option.value}>
          <button type="button" aria-current={option.value === value ? "true" : undefined}
            onClick={() => choose(option)}>
            <span>{option.label}</span>{option.value === value && <span aria-hidden="true">✓</span>}
          </button>
        </li>)}
        {!matches.length && <li className="timeline-picker-empty">No matching options</li>}
      </ul>
    </div>}
  </div>;
}

const millisecondsPerDay = 86_400_000;

function DateScrubber({ id, eventDays, onJump }) {
  const [position, setPosition] = useState(null);
  const oldest = eventDays.at(-1);
  const newest = eventDays[0];
  const min = Date.parse(oldest) / millisecondsPerDay;
  const max = Date.parse(newest) / millisecondsPerDay;
  const clamp = (value) => Math.min(max, Math.max(min, value));
  const sliderValue = clamp(position ?? max);
  const calendarDay = Math.round(sliderValue);
  const date = newest ? new Date(calendarDay * millisecondsPerDay).toISOString().slice(0, 10) : "";
  const formatted = (value) => day.format(new Date(`${value}T12:00:00`));
  const jumpDay = eventDays.find((value) => value <= date) || oldest;
  const moveWithKeyboard = (e) => {
    const adjustments = { ArrowLeft: -1, ArrowDown: -1, ArrowRight: 1, ArrowUp: 1, PageDown: -7, PageUp: 7 };
    if (Object.hasOwn(adjustments, e.key)) setPosition(clamp(calendarDay + adjustments[e.key]));
    else if (e.key === "Home") setPosition(min);
    else if (e.key === "End") setPosition(max);
    else return;
    e.preventDefault();
  };
  return <aside className="card timeline-scrubber" id={id} aria-label="Time scrubber">
    <h3>Jump to date</h3>
    {newest ? <>
      <label>Month and day
        <input type="date" min={oldest} max={newest} value={date}
          onChange={(e) => {
            const requested = e.target.valueAsNumber / millisecondsPerDay;
            if (Number.isFinite(requested)) setPosition(clamp(requested));
          }} />
      </label>
      <label className="timeline-range">Calendar days
        <input type="range" min={min} max={max} step="any" value={sliderValue} disabled={min === max}
          aria-valuetext={formatted(date)} onChange={(e) => setPosition(e.target.valueAsNumber)}
          onKeyDown={moveWithKeyboard} />
      </label>
      <div className="timeline-scrubber-ends"><span>{formatted(oldest)}</span><span>{formatted(newest)}</span></div>
      {date !== jumpDay && <p>No matching events on this date. Jump to {formatted(jumpDay)}.</p>}
      <button type="button" className="timeline-tool" onClick={() => onJump(jumpDay)}>Jump to events</button>
    </> : <p>No dated events match your filters.</p>}
  </aside>;
}

function TimelineBackToTop({ heading }) {
  const [visible, setVisible] = useState(false);
  useEffect(() => {
    const update = () => setVisible(window.scrollY > 360);
    update();
    window.addEventListener("scroll", update, { passive: true });
    return () => window.removeEventListener("scroll", update);
  }, []);
  if (!visible) return null;
  return <button type="button" className="timeline-back-to-top" aria-label="Back to top" title="Back to top"
    onClick={() => {
      heading.current?.focus({ preventScroll: true });
      const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
      window.scrollTo({ top: 0, behavior: motion.matches ? "instant" : "smooth" });
    }}>
    <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="1.8"
      strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="m6 13 6-6 6 6M12 7v13" /></svg>
  </button>;
}

function TimelineEventRow({ event, expanded, onOpen }) {
  const category = timelineCategory(event);
  const actor = actorName(event);
  const change = eventChangeSummary(event);
  return <div className="story-trigger" data-expanded={expanded}>
    <button type="button" id={`story-${event.event_id}`} className="timeline-event-open story-trigger-hit" aria-expanded={expanded}
      aria-labelledby={`story-label-${event.event_id}`} onClick={() => onOpen(event)} />
    <span className="story-preview">
      <strong className="story-preview-title" id={`story-label-${event.event_id}`}>{event.label || category}</strong>
      <span className="story-preview-meta">
        <span><span className="story-preview-label">Target</span> <b>{resourceLabel(event)}</b></span>
        {actor && <span><span className="story-preview-label">By</span> <OcidText value={actor} /></span>}
        {change && <span className="story-preview-change">{change}</span>}
        {event.linked_configuration && <span className="story-linked-change">Linked configuration change</span>}
      </span>
    </span>
    <span className="timeline-category"><i aria-hidden="true" />{category}</span>
    <span className="story-trigger-chevron" aria-hidden="true" />
  </div>;
}

import SavedFilters from "./SavedFilters.jsx";
export default function TimelineBrowser({ savedKey, savedRange,onRange,dateControls, active, suppressed, changes, suppressedChanges, inventory, historyDays, activityLoading, changesLoading, showEvent }) {
  const [mode, setMode] = useState("all");
  const [path, setPath] = useState(UNSELECTED);
  const [view, setView] = useState("active");
  const [type, setType] = useState("all");
  const [search, setSearch] = useState("");
  const [category, setCategory] = useState(ALL);
  const [user, setUser] = useState(ALL);
  const [collapse, setCollapse] = useState(true);
  const [descendants, setDescendants] = useState(true);
  const [limit, setLimit] = useState(PAGE);
  const [selected, setSelected] = useState(null);
  const [scrubbing, setScrubbing] = useState(false);
  const [jumpedEvent, setJumpedEvent] = useState(null);
  const scrubberId = useId();
  const heading = useRef(null);
  const loading = (type !== "configuration" && activityLoading) || (type !== "events" && changesLoading);
  const events = useMemo(() => timelineRecords(view === "suppressed" ? suppressed : active,
    view === "suppressed" ? suppressedChanges : changes, type, historyDays),
    [active, suppressed, changes, suppressedChanges, type, view, historyDays]);
  const compartments = useMemo(() => timelineCompartments([
    ...active, ...suppressed, ...timelineRecords([], [...changes, ...suppressedChanges], "configuration", historyDays),
  ], inventory), [active, suppressed, changes, suppressedChanges, inventory, historyDays]);
  const scoped = useMemo(() => events.filter((event) => !path || path === UNSELECTED ||
    inCompartment(compartmentPath(event), path, descendants)), [events, path, descendants]);
  const categories = useMemo(() => [...new Set(scoped.map(timelineCategory))].sort(), [scoped]);
  const selectedCategory = categories.includes(category) ? category : ALL;
  const users = useMemo(() => timelineUsers(scoped), [scoped]);
  const selectedUser = users.some(({ value }) => value === user) ? user : ALL;
  const ready = mode !== "compartment" || path !== UNSELECTED;
  const filtered = useMemo(() => {
    if (!ready) return [];
    const words = search.toLowerCase().trim().split(/\s+/).filter(Boolean);
    return scoped.filter((event) => {
      const configuration = event.configuration_change || event.linked_configuration;
      const details = [event.label, configuration?.change_id, ...(configuration?.diff || []).map(({ path }) => path),
        resourceLabel(event), event.resource?.id, event.resource?.raw_id, compartmentPath(event),
        timelineCategory(event), event.event_id, event.request_id, actorName(event), event.actor?.ip_address]
        .filter(Boolean).join(" ").toLowerCase();
      return (!selectedCategory || timelineCategory(event) === selectedCategory) &&
        (!selectedUser || timelineUserKey(event) === selectedUser) && words.every((term) => details.includes(term));
    }).sort((a, b) => (Date.parse(b.event_time) || 0) - (Date.parse(a.event_time) || 0));
  }, [ready, scoped, search, selectedCategory, selectedUser]);
  const groups = useMemo(() => groupBursts(filtered, collapse), [filtered, collapse]);
  const dates = useMemo(() => {
    const firstEvent = new Map();
    for (const event of filtered) {
      const key = timelineEventDay(event);
      if (key && !firstEvent.has(key)) firstEvent.set(key, event);
    }
    return { firstEvent, days: [...firstEvent.keys()].sort().reverse() };
  }, [filtered]);
  const resetResults = () => { setLimit(PAGE); setSelected(null); setJumpedEvent(null); };
  const chooseCompartment = (value) => {
    setPath(value);
    setDescendants(value !== ROOT_PATH);
    setCategory(ALL);
    setUser(ALL);
    resetResults();
  };
  const changeMode = (value) => {
    setMode(value);
    chooseCompartment(value === "compartment" ? UNSELECTED : ALL);
  };
  const openCompartment = (value) => { setMode("compartment"); chooseCompartment(value); };
  const closeEvent = () => setSelected(null);
  const toggleEvent = (event) => setSelected((current) => current === event.event_id ? null : event.event_id);
  const navigateEvent = (event, expand = true) => {
    const chapter = groups.findIndex(({ events }) => events.some((entry) => entry.event_id === event.event_id));
    if (chapter < 0) return;
    if (chapter >= limit) setLimit(Math.ceil((chapter + 1) / PAGE) * PAGE);
    if (expand) setSelected(event.event_id);
    else { setSelected(null); setJumpedEvent(event.event_id); }
    requestAnimationFrame(() => {
      const button = document.getElementById(`story-${event.event_id}`);
      button?.closest("details.timeline-burst")?.setAttribute("open", "");
      button?.focus({ preventScroll: true });
      button?.scrollIntoView({ block: expand ? "nearest" : "center" });
    });
  };

  return <section className="timeline-browser" aria-label="Event timeline">
    <div className="timeline-entry-heading">
      <h2 ref={heading} tabIndex={-1}>Event timeline</h2>
      {savedKey && <SavedFilters key={savedKey} storageKey={savedKey}
        capture={()=>({mode,path,view,type,search,category,user,collapse,descendants,savedRange})}
        apply={v=>{if(v.savedRange)onRange(v.savedRange);setMode(v.mode);setPath(v.path);setView(v.view);setType(v.type);setSearch(v.search);setCategory(v.category);setUser(v.user);setCollapse(v.collapse);setDescendants(v.descendants);}}/>}
      {loading ? <span className="timeline-count"><Pending>Loading events…</Pending></span> :
        ready && <span className="timeline-count" aria-live="polite">{filtered.length.toLocaleString()} {filtered.length === 1 ? "event" : "events"}</span>}
    </div>
    {dateControls}
    <div className="timeline-toolbar">
    <div className="timeline-scope-tabs" role="group" aria-label="Browse events">
      {[["compartment", "By Compartment"], ["all", "All Activity"]].map(([value, label]) =>
        <button type="button" key={value} aria-pressed={mode === value} onClick={() => { if (value !== mode) changeMode(value); }}>{label}</button>)}
    </div>
    <div className="timeline-options">
      <label className="timeline-toggle timeline-tool"><input type="checkbox" checked={collapse} disabled={!ready}
        onChange={(e) => { setCollapse(e.target.checked); resetResults(); }} /> Group repeated events</label>
      <button type="button" className="timeline-tool" aria-expanded={scrubbing && ready} aria-controls={scrubbing && ready ? scrubberId : undefined}
        disabled={!ready} onClick={() => setScrubbing((open) => !open)}>Time scrubber</button>
    </div>
    </div>
    <div className="card timeline-filter-bar">
      {mode === "compartment" && <>
        <TimelinePicker label="Compartment" value={path} onChange={chooseCompartment} options={[
          ...(path === UNSELECTED ? [{ value: UNSELECTED, label: "Select a compartment" }] : []),
          { value: ALL, label: "All compartments" },
          ...compartments.map((path) => ({ value: path, label: scopeName(path) })),
        ]} />
        <label className="timeline-toggle"><input type="checkbox" checked={descendants} disabled={!path || path === UNSELECTED}
          onChange={(e) => { setDescendants(e.target.checked); setCategory(ALL); setUser(ALL); resetResults(); }} /> Include descendants</label>
      </>}
      <TimelinePicker label="Record type" value={type}
        onChange={(value) => { setType(value); setCategory(ALL); setUser(ALL); resetResults(); }}
        options={[{ value: "all", label: "All records" }, { value: "configuration", label: "Configuration changes" }, { value: "events", label: "Activity events" }]} />
      <TimelinePicker label="Category" value={selectedCategory} disabled={!ready}
        onChange={(value) => { setCategory(value); resetResults(); }}
        options={[{ value: ALL, label: "All categories" }, ...categories.map((value) => ({ value, label: value }))]} />
      <TimelinePicker label="User" value={selectedUser} disabled={!ready} searchPlaceholder="User name or OCID…"
        onChange={(value) => { setUser(value); resetResults(); }}
        options={[{ value: ALL, label: "All users" }, ...users]} />
      <label className="timeline-search">Search<input type="search" value={search} disabled={!ready} placeholder="Event, field, resource OCID, or IP address…"
        onChange={(e) => { setSearch(e.target.value); resetResults(); }} /></label>
      <TimelinePicker label="Status" value={view}
        onChange={(value) => { setView(value); setCategory(ALL); setUser(ALL); resetResults(); }}
        options={[{ value: "active", label: "Active" }, { value: "suppressed", label: "Suppressed" }]} />
    </div>
    {ready && <div className="timeline-layout" data-scrubbing={scrubbing}>
      {scrubbing && <DateScrubber key={JSON.stringify([mode, path, descendants, selectedCategory, selectedUser, search, view, collapse, type, historyDays])}
        id={scrubberId} eventDays={dates.days}
        onJump={(value) => navigateEvent(dates.firstEvent.get(value), false)} />}
      <div className="timeline-story" aria-label="Matching events">
        {groups.slice(0, limit).map(({ events: burst }) => {
          const [event, ...earlier] = burst;
          const expanded = burst.find((entry) => entry.event_id === selected);
          const stamp = new Date(event.event_time);
          const validTime = event.event_time && Number.isFinite(stamp.getTime());
          return <article className="story-chapter" data-expanded={Boolean(expanded)} data-jumped={burst.some((entry) => entry.event_id === jumpedEvent)} data-tone={timelineTone(event)} key={event.event_id}>
            <time className="story-time" dateTime={validTime ? stamp.toISOString() : undefined}>
              {validTime ? <><strong>{clock.format(stamp)}</strong><span>{day.format(stamp)}</span></> : "Time unavailable"}
            </time>
            <div className="story-rail" aria-hidden="true"><i /></div>
            <div className="card story-chapter-card">
              <TimelineEventRow event={event} expanded={expanded === event} onOpen={toggleEvent} />
              {expanded === event && <React.Fragment key={event.event_id}>{showEvent(event, filtered, navigateEvent, closeEvent, openCompartment)}</React.Fragment>}
              {earlier.length > 0 && <details className="timeline-burst">
                <summary>{earlier.length} earlier {earlier.length === 1 ? "event" : "events"} in this group</summary>
                {earlier.map((entry) => <div className="story-burst-event" key={entry.event_id}>
                  <button type="button" id={`story-${entry.event_id}`} className="timeline-event-open" aria-expanded={expanded === entry} onClick={() => toggleEvent(entry)}>
                    {eventTime(entry.event_time)} · {eventChangeSummary(entry) || entry.label}<span className="story-chevron" aria-hidden="true">{expanded === entry ? "−" : "+"}</span>
                  </button>
                  {expanded === entry && showEvent(entry, filtered, navigateEvent, closeEvent, openCompartment)}
                </div>)}
              </details>}
            </div>
          </article>;
        })}
        {!groups.length && <div className="card mute">{loading ? "Loading events…" : "No events match these filters."}</div>}

      </div>
    </div>}
    {ready && groups.length > limit && <button type="button" className="timeline-tool" onClick={() => setLimit(limit + PAGE)}>Show more events</button>}
    <TimelineBackToTop heading={heading} />
  </section>;
}
