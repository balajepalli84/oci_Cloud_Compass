import ResizableTable from "../../ui/src/ResizableTable.jsx";
import React, { useEffect, useMemo, useRef, useState } from 'react';
import ChartLayout from './chart-layout.jsx';
import { billingWindow, browserTimeZone, localTimestamp } from './billing-time.mjs';
const days = (size = 7) => {
  const last = new Date();
  const first = new Date(last);
  first.setUTCDate(first.getUTCDate() - size + 1);
  return { from: first.toISOString().slice(0, 10), to: last.toISOString().slice(0, 10) };
};
const calendarMonths = () => {
  const now = new Date();
  const format = new Intl.DateTimeFormat(undefined, { month: 'long', year: 'numeric', timeZone: 'UTC' });
  return [1, 2, 3].map(offset => {
    const first = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - offset, 1));
    const last = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - offset + 1, 0));
    return { label: format.format(first), from: first.toISOString().slice(0, 10), to: last.toISOString().slice(0, 10) };
  });
};
const datePresets = () => [...[7, 14, 30].map(size => ({ label: `Last ${size} days`, snapshot: '1', ...days(size) })), ...calendarMonths()];
const fields = [['tenancy', 'Tenancy'], ['compartment', 'Compartment path'], ['region', 'Region'], ['service', 'Service']];
const resourceOcidPattern = /^ocid1\.[a-z0-9_-]+\.[a-z0-9_-]+\.[a-z0-9_.-]*[a-z0-9]$/;
const emptySelection = [];
const number = new Intl.NumberFormat();
const compactNumber = new Intl.NumberFormat(undefined, { notation: 'compact', maximumFractionDigits: 1 });
const percent = new Intl.NumberFormat(undefined, { style: 'percent', maximumFractionDigits: 1 });
const shortDate = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' });
const utcDate = day => shortDate.format(new Date(day + 'T00:00:00Z'));
function LocalTime({ value }) {
  return <time dateTime={value}>{localTimestamp(value)}</time>;
}
const identity = value => value;
function validateDates({ from, to }) {
  const count = (Date.parse(to) - Date.parse(from)) / 86400000 + 1;
  if (!Number.isFinite(count)) return 'Enter both dates.';
  if (count < 1) return 'The end date must be on or after the start date.';
  if (count > 93) return 'Choose a range of up to 93 days.';
  return '';
}

function readDates(form) {
  const fields = new FormData(form);
  return { from: fields.get('from'), to: fields.get('to') };
}
const moneyFormatters = new Map();
function money(value, currency) {
  if (!moneyFormatters.has(currency)) {
    moneyFormatters.set(currency, new Intl.NumberFormat(undefined, {
      style: 'currency', currency, currencyDisplay: 'narrowSymbol',
    }));
  }
  return moneyFormatters.get(currency).format(Number(value));
}
const colors = ['#3256df', '#0f9d8e', '#e46015', '#7548d8', '#c02b68', '#298849', '#ca820a', '#22738b', '#a6b0c1'];
const donutColors = [...colors.slice(0, 8), '#546897', '#b64c30', '#b65dab', '#568128'];
const serviceNames = {
  IDENTITY_AND_ACCESS_MANAGEMENT: 'Identity and Access Management',
  ORACLE_FUNCTIONS: 'OCI Functions',
  OKE_CONTROL_PLANE: 'Oracle Kubernetes Engine',
  AI_DATA_PLATFORM: 'AI Data Platform',
  ORALB: 'Oracle Load Balancer',
  NOSQL: 'Oracle NoSQL Database',
  KMS_SHARD6: 'Vault Key Management',
  COMPUTE: 'Compute',
  BLOCK_STORAGE: 'Block Storage',
  ANALYTICS_CLOUD: 'Oracle Analytics Cloud',
};
const acronyms = new Set(['AI', 'API', 'DNS', 'GPU', 'IAM', 'IP', 'OCI', 'OKE', 'SaaS', 'SQL', 'VCN', 'VM', 'WAF']);
const serviceName = code => serviceNames[code] || code.split('_').map(word =>
  acronyms.has(word) ? word : word.charAt(0).toUpperCase() + word.slice(1).toLowerCase()).join(' ');

function filterSummary(filters) {
  const selected = [...fields, ['resource', 'Resource']].flatMap(([key, label]) => {
    const values = filters[key];
    return values?.length ? [label + ' ' + values.map(key === 'service' ? serviceName : value => value).join(', ')] : [];
  });
  if (filters.resourceOcid) selected.push(`Resource OCID ${filters.resourceOcid}`);
  if (filters.tagNamespace) selected.push(`Defined tag ${filters.tagNamespace}.${filters.tagName} = ${filters.tagValue}`);
  return [billingWindow(filters.from, filters.to), ...selected].join(' · ');
}

function AdvancedOptions({ filters, onApplyResource, onApplyTag }) {
  const { resourceOcid = '', tagNamespace = '', tagName = '', tagValue = '' } = filters;
  function apply(event) {
    event.preventDefault();
    const input = event.currentTarget.elements.namedItem('resourceOcid');
    const value = input.value.trim();
    if (value && !resourceOcidPattern.test(value)) {
      input.setCustomValidity('Enter a valid resource OCID.');
      input.reportValidity();
      return;
    }
    onApplyResource(value);
  }

  return <details className="charge-details advanced-options">
    <summary><span className="charge-expand" aria-hidden="true"/>Advanced options</summary>
    <form onSubmit={apply}>
      <label>Resource OCID<input name="resourceOcid" key={resourceOcid} defaultValue={resourceOcid}
        maxLength={512} autoComplete="off" spellCheck={false} placeholder="ocid1…"
        onInput={event => event.currentTarget.setCustomValidity('')}/></label>
      <button className="primary" type="submit">Apply filter</button>
    </form>
    <form className="advanced-tag" key={JSON.stringify([tagNamespace, tagName, tagValue])} onSubmit={event => {
      event.preventDefault();
      const data = new FormData(event.currentTarget);
      onApplyTag({ tagNamespace: data.get('tagNamespace').trim(), tagName: data.get('tagName').trim(),
        tagValue: data.get('tagValue') });
    }}>
      <label>Defined tag namespace<input name="tagNamespace" defaultValue={tagNamespace} maxLength={100} required/></label>
      <label>Tag name<input name="tagName" defaultValue={tagName} maxLength={100} required/></label>
      <label>Tag value<input name="tagValue" defaultValue={tagValue} maxLength={512} required/></label>
      <button className="primary" type="submit">Apply tag filter</button>
    </form>
  </details>;
}

function resourceUrl(resource, region) {
  const url = new URL('https://cloud.oracle.com/search');
  url.search = new URLSearchParams({ category: 'resources', q: resource, region: region || 'us-ashburn-1' });
  return url.href;
}

function Panel({ title, subtitle, children }) {
  return <section className="panel"><h2>{title}</h2>{subtitle && <p className="muted sub">{subtitle}</p>}{children}</section>;
}

function UnmappedCharges({ onActivity, rows, currency, tenancies, OcidLabel }) {
  if (!rows?.length && !tenancies?.length) return null;
  return <details className="charge-details">
    <summary><span className="charge-expand" aria-hidden="true"/>Charges without a verified compartment path
      {rows?.length > 0 && <span className="charge-count">{number.format(rows.length)} groups</span>}
    </summary>
    {rows?.length ? <div className="charge-scroll">
      <ResizableTable layout="charges">
        <thead><tr><th scope="col">Tenancy</th><th scope="col">Reported compartment</th>
          <th scope="col">Service</th><th scope="col">Region</th><th scope="col">Charge days (UTC)</th>
          <th scope="col">Resources</th><th scope="col">Net spend</th></tr></thead>
        <tbody>{rows.map(({ tenancy, compartment, compartmentId, service, region, amount,
          firstDay, lastDay, resourceCount, resourceId, resourceName }) => {
          const consoleRegion = region && region !== 'Unassigned' ? region : undefined;
          return <tr key={JSON.stringify([tenancy, compartment, compartmentId, service, region])}>
            <td>{tenancy}</td>
            <td>{compartmentId ? <a className="charge-link" title={compartmentId}
              href={resourceUrl(compartmentId, consoleRegion)} target="_blank" rel="noopener">
              {compartment}<span aria-hidden="true"> ↗</span>
            </a> : compartment} <ActivityIcon value={compartmentId} label={compartment} onActivity={onActivity}/></td>
            <td>{serviceName(service)}</td><td>{region || '—'}</td>
            <td className="charge-days">{firstDay ? <>
              <time dateTime={firstDay} title={billingWindow(firstDay)}>{utcDate(firstDay)}</time>
              {lastDay && lastDay !== firstDay && <>–<time dateTime={lastDay} title={billingWindow(lastDay)}>{utcDate(lastDay)}</time></>}
            </> : '—'}</td>
            <td>{resourceId && !resourceName && OcidLabel && resourceOcidPattern.test(resourceId) ?
              <OcidLabel id={resourceId} region={consoleRegion} short/> : resourceId ? <a className="charge-link charge-resource" title={resourceId}
              href={resourceUrl(resourceId, consoleRegion)} target="_blank" rel="noopener">
              <span>{resourceName || resourceId}</span><span aria-hidden="true"> ↗</span>
            </a> : resourceCount ? number.format(resourceCount) : '—'} <ActivityIcon value={resourceId} label={resourceName || resourceId} onActivity={onActivity}/></td>
            <td>{money(amount, currency)}</td>
          </tr>;
        })}</tbody>
      </ResizableTable>
    </div> : <p className="muted sub">Affected tenancies include {tenancies.join(', ')}. No non-zero charge details are available.</p>}
  </details>;
}

function MultiPicker({ label, choices, selected, onChange, display = identity }) {
  const [draft, setDraft] = useState(selected);
  const [search, setSearch] = useState('');
  const popup = React.useRef(null);
  useEffect(() => {
    const dismiss = event => {
      const menu = popup.current;
      if (!menu?.open) return;
      if (event.type === 'pointerdown' && !menu.contains(event.target)) menu.open = false;
      if (event.type === 'keydown' && event.key === 'Escape' && menu.contains(event.target)) {
        event.preventDefault();
        menu.open = false;
        menu.querySelector('summary')?.focus();
      }
    };
    document.addEventListener('pointerdown', dismiss);
    document.addEventListener('keydown', dismiss);
    return () => {
      document.removeEventListener('pointerdown', dismiss);
      document.removeEventListener('keydown', dismiss);
    };
  }, []);
  const term = search.trim().toLowerCase();
  const options = useMemo(() => [...new Set([...choices, ...selected])].filter(value =>
    value.toLowerCase().includes(term) || display(value).toLowerCase().includes(term)), [choices, selected, term, display]);
  const draftSet = useMemo(() => new Set(draft), [draft]);
  const allVisibleSelected = options.every(value => draftSet.has(value));
  return <details className="multi-picker" ref={popup} onToggle={event => {
    if (event.currentTarget.open) {
      setDraft(selected);
      setSearch('');
    }
  }}>
    <summary><span>{label}</span><strong>{selected.length ? `${selected.length} selected` : 'All'}</strong></summary>
    <div className="picker-popup">
      <input type="search" aria-label={`Search ${label.toLowerCase()}`} placeholder={`Search ${label.toLowerCase()}`}
        value={search} onChange={event => setSearch(event.target.value)}/>
      <div className="picker-options">
        {options.map(value => <label key={value} title={value}>
          <input type="checkbox" checked={draftSet.has(value)} onChange={event =>
            setDraft(items => event.target.checked ? [...items, value] : items.filter(item => item !== value))}/>
          <span>{display(value)}</span>
        </label>)}
        {!options.length && <p className="muted">No matching values</p>}
      </div>
      <div className="picker-actions">
        <button type="button" className="clear" disabled={!options.length} onClick={() => {
          const visible = new Set(options);
          setDraft(allVisibleSelected ? draft.filter(value => !visible.has(value)) : [...new Set([...draft, ...options])]);
        }}>{options.length && allVisibleSelected ? 'Clear visible' : 'Select visible'}</button>
        <button type="button" className="clear" onClick={() => setDraft([])}>Clear selection</button>
        <button type="button" className="primary" onClick={() => {
          onChange(draft);
          popup.current.open = false;
          popup.current.querySelector('summary')?.focus();
        }}>Apply</button>
      </div>
    </div>
  </details>;
}

function ActivityIcon({value,label=value,onActivity}) {
  return onActivity && value ? <button type="button" className="activity-shortcut" title={"View Activity for "+label} aria-label={"View Activity for "+label} onClick={()=>onActivity(value)}>
    <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M2 12h5l3-7 4 14 3-7h5"/>
    </svg>
  </button> : null;
}
function Horizontal({ onActivity, rows, currency, onSelect, selected, display = value => value }) {
  const max = Math.max(1, ...rows.map(([, v]) => Math.abs(Number(v))));
  if (!rows.length) return <p className="empty">No matching spend</p>;
  return <div className="horizontal service-rows">{rows.map(([label, value], index) =>
    <div className="finops-action-row" key={label}><button type="button" className="bar-row" aria-pressed={selected.includes(label)}
      onClick={() => onSelect(label)} title={display(label) + ' · ' + money(value, currency)}
      style={{ '--series': colors[index % 8] }}>
      <span className="bar-label"><i aria-hidden="true"/><span className="clip">{display(label)}</span></span>
      <span className="bar-track"><span className={Number(value) < 0 ? 'credit' : ''}
        style={{ width: Math.abs(Number(value)) / max * 100 + '%' }}/></span>
      <strong>{money(value, currency)}</strong>
    </button><ActivityIcon value={label} label={display(label)} onActivity={onActivity}/></div>)}</div>;
}

function Resources({ onActivity, rows, details, currency, onSelect, selected, fallbackRegion, OcidLabel }) {
  const max = Math.max(1, ...rows.map(([, value]) => Math.abs(Number(value))));
  if (!rows.length) return <p className="empty">No matching spend</p>;
  return <div className="horizontal resource-rows">{rows.map(([id, amount]) => {
    const info = details[id] || {};
    const name = info.name || id;
    return <div className={onActivity?"resource-row with-activity":"resource-row"} key={id}>
      {!info.name && OcidLabel && resourceOcidPattern.test(id) ? <OcidLabel id={id} region={info.region || fallbackRegion} short/> :
      <a href={resourceUrl(id, info.region || fallbackRegion)} target="_blank" rel="noopener"
        title={name === id ? id : `${name}\n${id}`} aria-label={`Search OCI Console for ${name}`}>
        <span className="clip">{name}</span><span aria-hidden="true">↗</span>
      </a>}
      <ActivityIcon value={id} label={name} onActivity={onActivity}/>
      <button type="button" className="resource-spend" aria-pressed={selected.includes(id)}
        aria-label={`Filter resource ${name} · ${money(amount, currency)}`} onClick={() => onSelect(id)}>
        <span className="bar-track"><span className={Number(amount) < 0 ? 'credit' : ''}
          style={{ width: Math.abs(Number(amount)) / max * 100 + '%' }}/></span>
        <strong>{money(amount, currency)}</strong>
      </button>
    </div>;
  })}</div>;
}

function Tenancies({ rows, currency, onSelect, selected }) {
  const max = Math.max(1, ...rows.map(([, v]) => Math.abs(Number(v))));
  if (!rows.length) return <p className="empty">No matching spend</p>;
  return <div className="columns">{rows.map(([label, value]) =>
    <button type="button" key={label} className="column" aria-pressed={selected.includes(label)}
      onClick={() => onSelect(label)} title={label + ' · ' + money(value, currency)}>
      <span className="column-plot"><strong>{money(value, currency)}</strong>
        <i className={Number(value) < 0 ? 'credit' : ''} style={{ height: Math.abs(Number(value)) / max * 72 + '%' }}/></span>
      <span className="clip">{label}</span>
    </button>)}</div>;
}

function Donut({ onActivity, values, currency, onSelect, selected }) {
  const [hovered, setHovered] = useState(null);
  const [focused, setFocused] = useState(null);
  const entries = (values.items || []).map(([label, cost], index) => ({
    label, amount: Number(cost), color: donutColors[index % donutColors.length],
    direct: label.endsWith(' (direct charges)'),
  }));
  if (Number(values.other) > 0) entries.push({
    label: values.otherCount ? `Other (${values.otherCount})` : 'Other',
    amount: Number(values.other), color: colors[8], other: true,
  });
  const total = entries.reduce((sum, entry) => sum + entry.amount, 0);
  if (!total) return <p className="empty">No positive spend{Number(values.credits) < 0 && ' · Credits ' + money(values.credits, currency)}</p>;
  let end = 0;
  const segments = entries.map(entry => {
    const start = end;
    end += entry.amount / total * 100;
    return { ...entry, start, length: end - start };
  });
  const segmentKey = entry => entry.other ? '' : entry.label;
  const active = entries.find(entry => segmentKey(entry) === (hovered ?? focused));
  const lift = ({ start, length }) => {
    const angle = (start + length / 2) * Math.PI / 50 - Math.PI / 2;
    return { '--lift-x': Math.cos(angle) * 9 + 'px', '--lift-y': Math.sin(angle) * 9 + 'px' };
  };
  const arc = ({ start, length }) => ({
    cx: 70, cy: 70, r: 55, pathLength: 100, fill: 'none', strokeWidth: 25,
    strokeDasharray: `${entries.length > 1 ? Math.max(length * .75, length - .16) : length} 100`,
    strokeDashoffset: -start, transform: 'rotate(-90 70 70)',
  });
  return <>
    <div className="breakdown">
      <div className="ring">
        <svg viewBox="-9 -9 158 158" aria-hidden="true">
          {segments.map(segment => {
            const { label, color } = segment;
            const lifted = segmentKey(segment) === (hovered ?? focused);
            return <g key={segmentKey(segment)} className={lifted ? 'donut-segment lifted' : 'donut-segment'}
              style={lift(segment)}>
              <circle {...arc(segment)} stroke={color} opacity={lifted || !selected.length || selected.includes(label) ? 1 : .38}/>
            </g>;
          })}
          {segments.map(segment => {
            const { label, other, direct } = segment;
            const key = segmentKey(segment);
            return <g key={key} className={other || direct ? undefined : 'slice'}
              onPointerEnter={() => setHovered(key)} onPointerLeave={() => setHovered(null)}
              onClick={other || direct ? undefined : () => onSelect(label)}>
              <circle {...arc(segment)} stroke="transparent" className="donut-hit"/>
              {key === hovered && <g className="donut-offset-hit" style={lift(segment)}>
                <circle {...arc(segment)} stroke="transparent" className="donut-hit"/>
              </g>}
            </g>;
          })}
        </svg>
        <div className="ring-total" aria-hidden="true"><strong>{money(active?.amount ?? total, currency)}</strong>
          {active && <small>{percent.format(active.amount / total)} of spend</small>}</div>
      </div>
      <div className="legend">{entries.map(({ label, amount, color, other, direct }) =>
        <div className="finops-action-row" key={other ? 'other-group' : label}><button type="button" disabled={other || direct} aria-pressed={selected.includes(label)}
          className={active?.label === label ? 'legend-active' : undefined}
          onPointerEnter={() => setHovered(other ? '' : label)} onPointerLeave={() => setHovered(null)}
          onFocus={() => setFocused(label)} onBlur={() => setFocused(null)}
          onClick={() => onSelect(label)} title={label + ' · ' + money(amount, currency)}>
          <span className="swatch" style={{ background: color }}/><span className="clip">{label}</span>
          <strong>{money(amount, currency)}</strong><small>{(amount / total * 100).toFixed(1)}%</small>
        </button>{!other && <ActivityIcon value={label} onActivity={onActivity}/>}</div>)}</div>
    </div>
    {Number(values.credits) < 0 && <p className="muted credits">Credits shown in total spend · {money(values.credits, currency)}</p>}
  </>;
}

const localHour = new Intl.DateTimeFormat(undefined, { hour:'numeric', minute:'2-digit', hourCycle:'h23' });

function DailySpend({ rows, availableDays, currency, onSelect, hourly }) {
  const [hovered, setHovered] = useState(null);
  const [focused, setFocused] = useState(null);
  const available = new Set(availableDays);
  const selectedDay = rows.length === 1 ? rows[0][0] : null;
  const plottedRows = hourly?.rows || rows;
  const reported = hourly ? new Set(hourly.availableHours) : available;
  const data = plottedRows.map(([day, value]) => ({ day, value: reported.has(day) ? Number(value) : null }));
  const drilldown = Boolean(selectedDay);
  if (!available.size || !rows.length) return <p className="empty">No reports for these dates</p>;
  const amounts = data.map(({ value }) => value ?? 0);
  const max = Math.max(0, ...amounts);
  const min = Math.min(0, ...amounts);
  const rawStep = (max - min || 1) / 4;
  const magnitude = 10 ** Math.floor(Math.log10(rawStep));
  const step = ([1, 2, 2.5, 5, 10].find(size => size * magnitude >= rawStep) || 10) * magnitude;
  const lowerStep = Math.floor(min / step);
  const upperStep = Math.ceil((max || (min === 0 ? 1 : 0)) / step);
  const scale = value => (value / step - lowerStep) / (upperStep - lowerStep) * 100;
  const ticks = Array.from({ length: upperStep - lowerStep + 1 }, (_, index) => (lowerStep + index) * step);
  const zero = scale(0);
  const active = !hourly && drilldown ? data[0] : data.find(({ day }) => day === (hovered ?? focused));
  const shortLabels = data.length > 7;
  const displayedRange = selectedDay ? billingWindow(selectedDay) : billingWindow(data[0].day, data.at(-1).day);
  return <>
    <div className="trend-readout">
      <span>{active ? (hourly ? localTimestamp(active.day) : billingWindow(active.day)) : displayedRange}</span>
      {active && <strong>{active.value == null ? 'Report unavailable' : money(active.value, currency)}</strong>}
    </div>
    <div className="trend-scroll"><div className="trend"
      style={{ '--days': data.length, '--day-width': shortLabels ? '19px' : '42px' }}>
      <div className="trend-axis" aria-hidden="true">{ticks.map(tick =>
        <span key={tick} style={{ bottom: scale(tick) + '%' }}>{compactNumber.format(tick)}</span>)}</div>
      <div className="trend-plot">
        <div className="trend-grid" aria-hidden="true">{ticks.map(tick =>
          <i key={tick} className={tick === 0 ? 'zero' : undefined} style={{ bottom: scale(tick) + '%' }}/>)}</div>
        {data.map(({ day, value }, index) => {
          const period = hourly ? localTimestamp(day) : `Billing day ${utcDate(day)} · ${billingWindow(day)}`;
          const label = `${period} · ${value == null ? 'Report unavailable' : money(value, currency)}`;
          const detail = <span className={value == null ? 'trend-missing' : value < 0 ? 'trend-bar credit' : 'trend-bar'}
            style={value == null ? undefined : { bottom: Math.min(zero, scale(value)) + '%', height: Math.abs(scale(value) - zero) + '%' }}/>;
          const attributes = {
            'aria-label': label, title: label,
            className: `trend-day${active?.day === day ? ' active' : ''}`,
            onPointerEnter: () => setHovered(day), onPointerLeave: () => setHovered(null),
          };
          return <div key={day} className="trend-slot">
            {value == null || drilldown ? <div {...attributes} role="img" tabIndex={hourly ? 0 : undefined}
              onFocus={() => setFocused(day)} onBlur={() => setFocused(null)}>{detail}</div>
              : <button {...attributes} type="button" onFocus={() => setFocused(day)} onBlur={() => setFocused(null)}
                onClick={() => { setHovered(null); setFocused(null); onSelect(day); }}>{detail}</button>}
            <time className="trend-date" dateTime={day} title={period} aria-hidden="true">
              {hourly ? (index % 3 === 0 ? localHour.format(new Date(day)) : '') : shortLabels ? Number(day.slice(-2)) : utcDate(day)}
            </time>
          </div>;
        })}
      </div>
    </div></div>
    <div className="trend-key">
      {!drilldown && <span>Select a bar to view hourly spend</span>}
      {drilldown && !hourly && <span>Hourly data is unavailable for this billing day.</span>}
      {min < 0 && <span className="trend-credit-key">Net credit</span>}
      {reported.size < plottedRows.length && <span className="trend-missing-key">Report unavailable</span>}
    </div>
  </>;
}

const rateCardAmount = new Intl.NumberFormat(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 });
function Budget({ rows, asOf }) {
  const stamp = asOf ? new Date(asOf) : null;
  return <>
    <div className="budget-meta">
      <span>Current budget cycle · Rate-card amounts</span>
      {stamp && !Number.isNaN(stamp.valueOf()) && <LocalTime value={asOf}/>}
    </div>
    {rows.length ? <>
      <div className="budget-key"><span>Actual</span><span>Forecast</span><span>Budget limit</span></div>
      <div className="budget-scroll">
        <ResizableTable layout="budgets" className="budget-table">
          <thead><tr><th scope="col">Budget</th><th scope="col">Actual</th><th scope="col">Forecast</th><th scope="col">Limit</th></tr></thead>
          <tbody>{rows.map((row, index) => {
            const { current, forecast, limit } = row;
            const number = value => value == null ? '—' : rateCardAmount.format(Number(value));
            const maximum = Math.max(Number(limit), Number(current), Number(forecast), 1) * 1.08;
            const position = value => Math.max(0, Number(value)) / maximum * 100 + '%';
            const overLimit = limit != null && forecast != null && Number(forecast) > Number(limit);
            const share = value => value != null && Number(limit) > 0
              ? <small className="budget-share">{percent.format(Number(value) / Number(limit))} of limit</small> : null;
            return <tr key={row.id || `${row.name}-${index}`}>
              <th scope="row">
                <span className="budget-name" title={(row.paths || []).join('\n') || row.name}>{row.name}</span>
                <span className="budget-meter" aria-hidden="true">
                  <i className="budget-actual" style={{ width: position(current) }}/>
                  {limit != null && <i className="budget-limit" style={{ left: position(limit) }}/>}
                  {forecast != null && <i className={overLimit ? 'budget-forecast over-limit' : 'budget-forecast'}
                    style={{ left: position(forecast) }}/>}
                </span>
              </th>
              <td>{number(current)}{share(current)}</td>
              <td className={overLimit ? 'over-limit' : ''}>{number(forecast)}{share(forecast)}</td><td>{number(limit)}</td>
            </tr>;
          })}</tbody>
        </ResizableTable>
      </div>
      <p className="budget-foot">Budget totals follow tenancy and compartment targets. They cover the full budget cycle.</p>
    </> : <p className="empty">No budget snapshot matches this tenancy and compartment scope.</p>}
  </>;
}

export default function Dashboard({ savedKey, FilterPresets, onActivity, native = false, directPresets = false, auth = null, endpointPath = 'api/dashboard', embedded = false, OcidLabel }) {
  const [signedIn, setSignedIn] = useState(native);
  const [checking, setChecking] = useState(!native);
  const [filters, setFilters] = useState(() => { const day=embedded && /^#cost=(\d{4}-\d{2}-\d{2})$/.exec(location.hash)?.[1]; return day ? {...days(), from:day,to:day,snapshot:''} : {...days(),snapshot:'1'}; });
  const [draftDates, setDraftDates] = useState(null);
  const [dateInputVersion, setDateInputVersion] = useState(0);
  const [previousRange, setPreviousRange] = useState(null);
  const periodSelect = useRef(null);
  const fromDate = useRef(null);
  const [result, setResult] = useState(null);
  const [importRefresh, setImportRefresh] = useState(0);
  const [renderedFilters, setRenderedFilters] = useState(null);
  const [failedFilters, setFailedFilters] = useState(null);
  const [message, setMessage] = useState('');
  const [loading, setLoading] = useState(false);
  const [seconds, setSeconds] = useState(0);
  const activeRequest = useRef(null);
  const currentUser = useRef(null);
  const signingOut = useRef(false);
  const browserSnapshots = useRef(new Map());

  function acceptSession(user) {
    currentUser.current = user;
    setSignedIn(Boolean(user?.access_token));
  }

  function clearSession() {
    browserSnapshots.current.clear();
    acceptSession(null);
    setResult(null);
  }

  useEffect(() => {
    if (native) return;
    let stopped = false;
    const unsubscribe = [];
    auth.then(async ({ signIn, restoreSignIn, renewSignIn }) => {
      if (stopped) return;
      unsubscribe.push(
        signIn.events.addUserLoaded(user => {
          if (!stopped && !signingOut.current && !user.expired) acceptSession(user);
        }),
        signIn.events.addAccessTokenExpiring(() =>
          signingOut.current ? undefined : renewSignIn(currentUser.current).catch(() => null)),
        signIn.events.addAccessTokenExpired(async () => {
          if (signingOut.current) return;
          const expired = currentUser.current;
          if (!expired) return;
          const renewed = await renewSignIn(expired).catch(() => null);
          if (renewed?.access_token || stopped || signingOut.current || currentUser.current !== expired) return;
          activeRequest.current?.abort();
          setLoading(false);
          clearSession();
          setMessage('Your session expired. Sign in again to view costs.');
          await signIn.removeUser();
        }),
      );
      const active = await restoreSignIn();
      if (!stopped && active && !active.expired) acceptSession(active);
    }).catch(() => {
      if (!stopped) setMessage('Oracle sign-in could not be completed.');
    }).finally(() => { if (!stopped) setChecking(false); });
    return () => { stopped = true; unsubscribe.forEach(remove => remove()); };
  }, []);

  useEffect(() => {
    if (!signedIn) return;
    const snapshotKey = filters.snapshot === '1' &&
      !['tenancy', 'compartment', 'region', 'service', 'resource', 'resourceOcid', 'tagNamespace', 'currency']
        .some(key => filters[key]?.length)
      ? `${filters.from}/${filters.to}` : null;
    const saved = !native && snapshotKey && browserSnapshots.current.get(snapshotKey);
    if (saved && !currentUser.current?.expired && performance.now() < saved.expiresAt) {
      setResult(saved.body);
      setRenderedFilters(filters);
      setFailedFilters(null);
      setMessage('');
      setLoading(false);
      return;
    }
    const abort = new AbortController();
    activeRequest.current = abort;
    const endpoint = new URL(endpointPath, document.baseURI);
    endpoint.searchParams.set('from', filters.from);
    endpoint.searchParams.set('to', filters.to);
    if (filters.from === filters.to) endpoint.searchParams.set('hourly', '1');
    if (snapshotKey) endpoint.searchParams.set('snapshot', '1');
    const headers = { 'x-finops-filters': encodeURIComponent(JSON.stringify(filters)) };
    setLoading(true);
    setSeconds(0);
    const start = performance.now();
    const timer = setInterval(() => setSeconds(Math.floor((performance.now() - start) / 1000)), 250);
    setMessage('');
    setFailedFilters(null);
    const send = user => fetch(endpoint, {
      headers: user ? { ...headers, authorization: 'Bearer ' + user.access_token } : headers,
      signal: abort.signal, redirect: native ? 'manual' : 'follow',
    });
    async function load() {
      if (directPresets && native && snapshotKey) {
        const count = [7, 14, 30].find(n => {
          const range = days(n);
          return filters.from === range.from && filters.to === range.to;
        });
        if (count) {
          const url = new URL(`api/snapshots/finops-${count}`, document.baseURI);
          const reply = await fetch(url, {signal: abort.signal, redirect: 'manual'});
          if (reply.type === 'opaqueredirect' || [401, 403].includes(reply.status)) return reply;
          if (reply.ok) {
            const saved = await reply.json();
            const stamp = new Date(saved.generatedAt);
            if (saved.result && Number.isFinite(stamp.getTime()) && stamp <= new Date() &&
                saved.to === stamp.toISOString().slice(0, 10) &&
                saved.from === new Date(stamp.getTime() - (count - 1) * 86400000).toISOString().slice(0, 10)) {
              return Response.json({...saved.result, snapshotAsOf: saved.generatedAt, snapshotFrom: saved.from, snapshotTo: saved.to});
            }
          }
        }
      }
      const used = currentUser.current;
      const reply = await send(used);
      if (native || reply.status !== 401 || abort.signal.aborted || signingOut.current) return reply;
      const latest = currentUser.current;
      const { renewSignIn } = await auth;
      const renewed = latest !== used && latest?.access_token ? latest : await renewSignIn(latest).catch(() => null);
      return renewed?.access_token && !abort.signal.aborted ? send(renewed) : reply;
    }
    load()
      .then(async reply => {
        if (abort.signal.aborted) return;
        if (reply.type === 'opaqueredirect' || reply.status === 401) {
          setResult(null);
          setMessage('Your Oracle session could not be validated. Sign in again to view costs.');
          if (!native) {
            setLoading(false);
            clearSession();
            const { signIn } = await auth;
            await signIn.removeUser();
          }
          return;
        }
        if (reply.status === 403) {
          browserSnapshots.current.clear();
          setResult(null);
          setMessage('This sign-in is not authorized to view dashboard data.');
          return;
        }
        if (reply.status === 414 || reply.status === 431) {
          throw Error('That selection is too large. Select fewer values and try again.');
        }
        const body = await reply.json().catch(() => null);
        if (!reply.ok || !body) {
          const reason = [body?.error || body?.message, body?.detail].filter(value => typeof value === 'string');
          const requestId = reply.headers.get('opc-request-id');
          throw Error([`HTTP ${reply.status}`, ...reason, requestId && `Request ID ${requestId}`].filter(Boolean).join(' · '));
        }
        if (!abort.signal.aborted) {
          if (!native && snapshotKey && body.snapshotAsOf) {
            const snapshots = browserSnapshots.current;
            if (snapshots.size >= 3 && !snapshots.has(snapshotKey)) snapshots.delete(snapshots.keys().next().value);
            snapshots.set(snapshotKey, { body, expiresAt: performance.now() + 60000 });
          }
          setResult(body);
          setRenderedFilters(filters);
        }
      }).catch(error => {
        if (!abort.signal.aborted) {
          setMessage(error.message);
          setFailedFilters(filters);
        }
      }).finally(() => {
        clearInterval(timer);
        if (!abort.signal.aborted) setLoading(false);
      });
    return () => { clearInterval(timer); abort.abort(); };
  }, [signedIn, filters, endpointPath, native, directPresets, auth, importRefresh]);

  useEffect(() => {
    if (!native || !signedIn || loading || result?.importRevision == null || filters !== renderedFilters) return;
    const controller = new AbortController();
    let checking = false;
    const check = async () => {
      if (checking || document.hidden) return;
      checking = true;
      try {
        const url = new URL(endpointPath, document.baseURI);
        url.search = new URLSearchParams({from:filters.from, to:filters.to, importRevisionOnly:"1"});
        const reply = await fetch(url, {signal:controller.signal, redirect:"manual"});
        if (!reply.ok) return;
        const {importRevision} = await reply.json();
        if (!controller.signal.aborted && importRevision != null && importRevision !== result.importRevision)
          setImportRefresh(n=>n+1);
      } catch { /* A later poll or manual refresh can retry. */ }
      finally { checking=false; }
    };
    const timer=setInterval(check,60000);
    document.addEventListener("visibilitychange",check);
    return ()=>{clearInterval(timer);controller.abort();document.removeEventListener("visibilitychange",check);};
  }, [native,signedIn,endpointPath,filters,renderedFilters,result,loading]);

  const selection = key => filters[key] || emptySelection;
  const readDateDraft = event => setDraftDates(readDates(event.currentTarget.form));
  const discardDateDraft = () => {
    setDraftDates(null);
    setDateInputVersion(version => version + 1);
  };
  const changeFilters = update => {
    setFilters(update);
  };
  const set = (key, value) => changeFilters(previous => ({ ...previous, [key]: value }));
  const toggle = (key, value) => changeFilters(previous => {
    const prior = previous[key] || emptySelection;
    return { ...previous, [key]: prior.includes(value) ? prior.filter(item => item !== value) : [...prior, value] };
  });
  const applyResourceOcid = resourceOcid => changeFilters(previous => (previous.resourceOcid || '') === resourceOcid
    ? previous : { ...previous, resourceOcid, resource: undefined });
  const applyTag = tag => changeFilters(previous => ({ ...previous, ...tag }));
  const clearTag = () => changeFilters(({ tagNamespace, tagName, tagValue, ...previous }) => previous);
  const presets = datePresets();
  const changePeriod = value => {
    if (value === 'custom') {
      setDraftDates({ from: filters.from, to: filters.to });
      fromDate.current?.focus();
      return;
    }
    const preset = presets.find(item => item.label === value);
    if (preset) {
      setPreviousRange(null);
      discardDateDraft();
      changeFilters(previous => ({ ...previous, from: preset.from, to: preset.to, snapshot: preset.snapshot }));
    }
  };
  const dateError = draftDates && validateDates(draftDates);
  const applyDates = event => {
    event.preventDefault();
    if (!draftDates) return;
    const dates = readDates(event.currentTarget);
    if (validateDates(dates)) {
      setDraftDates(dates);
      return;
    }
    setPreviousRange(null);
    discardDateDraft();
    changeFilters(previous => ({ ...previous, ...dates, snapshot: undefined }));
  };
  const selectDay = day => {
    const { from, to, snapshot } = renderedFilters;
    setPreviousRange({ from, to, snapshot });
    discardDateDraft();
    changeFilters(previous => ({ ...previous, from: day, to: day, snapshot: undefined }));
  };
  const restoreRange = () => {
    changeFilters(previous => ({ ...previous, ...previousRange }));
    discardDateDraft();
    setPreviousRange(null);
    periodSelect.current?.focus();
  };
  const charts = result?.charts || {};
  const currency = result?.currency || 'USD';
  const stale = result && failedFilters === filters;
  const showingResult = result && (renderedFilters === filters || stale);
  const chartSelection = key => renderedFilters?.[key] || emptySelection;
  const active = [...fields, ['resource', 'Resource']].flatMap(([key, label]) =>
    selection(key).map(value => ({ key, label, value })));
  if (filters.resourceOcid) active.push({ key: 'resourceOcid', label: 'Resource OCID', value: filters.resourceOcid });
  if (filters.tagNamespace) active.push({ key: 'tagNamespace', label: 'Defined tag',
    value: `${filters.tagNamespace}.${filters.tagName} = ${filters.tagValue}` });
  function removeFilter(key, value) {
    if (key === 'resourceOcid') applyResourceOcid('');
    else if (key === 'tagNamespace') clearTag();
    else toggle(key, value);
  }
  const period = !draftDates && presets.find(item => filters.from === item.from && filters.to === item.to);

  async function signOut() {
    signingOut.current = true;
    activeRequest.current?.abort();
    setLoading(false);
    setResult(null);
    if (native) {
      const url = new URL('auth/logout', document.baseURI);
      url.searchParams.set('postLogoutUrl', new URL('./', document.baseURI).href);
      window.location.assign(url);
      return;
    }
    clearSession();
    const { signIn, signOutOfDashboard } = await auth;
    try { await signOutOfDashboard(); } catch { await signIn.removeUser(); }
  }

  const Container = embedded ? 'section' : 'main';
  return <>
    {!embedded && <header className="top"><div className="shell masthead"><div className="brand"><span className="oracle-mark" aria-hidden="true"/>OCI FinOps</div>
      {signedIn && <button className="header-button" onClick={signOut}>Sign out</button>}
    </div></header>}
    <Container className={embedded ? 'finops-content' : 'shell'} aria-label={embedded ? 'FinOps' : undefined}>
      {savedKey && FilterPresets && <FilterPresets key={savedKey} storageKey={savedKey} capture={()=>filters} apply={v=>{setDraftDates(null);setPreviousRange(null);setFilters(v);setDateInputVersion(i=>i+1);}}/>}
      {!embedded && <div className="heading"><div><h1>Cost and usage</h1><p className="muted">Cloud spend and budget forecasts</p></div>
        {showingResult && result.latestCharge && <p className="fresh">Latest charge period <strong><LocalTime value={result.latestCharge}/></strong></p>}
      </div>}
      {!signedIn ? <section className="panel sign-in"><button className="primary" disabled={checking} onClick={async () => {
        setMessage('');
        try { const { signIn } = await auth; await signIn.signinRedirect(); }
        catch { setMessage('Oracle sign-in could not be started.'); }
      }}>{checking ? 'Checking sign-in…' : 'Sign in with Oracle'}</button></section> : <>
        {stale && <p className="stale-results" role="status">
          <strong>Showing previous results.</strong> These charts use {filterSummary(renderedFilters)}.
        </p>}
        {showingResult && <div className="kpis">
          <Panel title="Effective spend"><strong className="metric">{money(result.total, currency)}</strong></Panel>
          <Panel title="Resources"><strong className="metric">{number.format(result.resources)}</strong></Panel>
          <Panel title="Compartment paths"><strong className="metric">{number.format(result.compartments)}</strong></Panel>
        </div>}
        <div className="filter-toolbar">
          {embedded && showingResult && result.latestCharge && <span className="muted" role="status">
            Latest charge <LocalTime value={result.latestCharge}/>
          </span>}
          <label className="date-preset">Date range<select ref={periodSelect} aria-label="Date range" value={period?.label || 'custom'}
            onChange={event => changePeriod(event.target.value)}>
            {presets.map(({ label }) => <option key={label}>{label}</option>)}
            <option value="custom">Custom dates</option>
          </select></label>
        </div>
        <section className="panel filters" aria-label="Cost filters">
          <form className="filter-fields" onSubmit={applyDates}>
            {fields.map(([key, label]) => <MultiPicker key={key} label={label}
              choices={result?.options?.[key] || emptySelection} selected={selection(key)} onChange={values => set(key, values)}
              display={key === 'service' ? serviceName : undefined}/>)}
            <label>First billing date<input ref={fromDate} name="from" type="date" defaultValue={filters.from}
              key={filters.from + ':' + dateInputVersion} onInput={readDateDraft}/></label>
            <label>Last billing date<input name="to" type="date" defaultValue={filters.to}
              key={filters.to + ':' + dateInputVersion} onInput={readDateDraft}/></label>
            {draftDates && <div className="custom-dates">
              {dateError && <span role="status">{dateError}</span>}
              <button type="button" className="clear" onClick={discardDateDraft}>Cancel</button>
              <button type="submit" className="primary" disabled={Boolean(dateError)}>Apply dates</button>
            </div>}
          </form>
          <p className="coverage">OCI groups costs by UTC billing day. In your time zone ({browserTimeZone}), the selected window runs from {billingWindow(filters.from, filters.to)}.</p>
          <AdvancedOptions filters={filters} onApplyResource={applyResourceOcid} onApplyTag={applyTag}/>
        </section>
        <div className="filter-controls">
          {(active.length > 0 || previousRange) && <span className="filter-label">Filtered to</span>}
          {previousRange && <span className="day-filter">
            <strong>{billingWindow(filters.from)}</strong>
            <button type="button" className="clear" autoFocus onClick={restoreRange}
              title={`Restore ${billingWindow(previousRange.from, previousRange.to)}`}>
              <span aria-hidden="true">↶ </span>Back to date range
            </button>
          </span>}
          {active.map(({ key, label, value }) =>
            <button type="button" className="chip" key={key + value}
              onClick={() => removeFilter(key, value)}
              aria-label={`Remove ${label} ${value}`} title={value}>
              {label} <strong>{key === 'service' ? serviceName(value) : value}</strong><span aria-hidden="true">×</span>
            </button>)}
          {onActivity && filters.tagValue && /^(?:createdby|updatedby|owner|principal|user)$/i.test(filters.tagName || "") &&
            <ActivityIcon value={filters.tagValue} onActivity={onActivity}/>}
          {active.length > 0 && <button type="button" className="clear" onClick={() =>
            changeFilters(({ from, to, snapshot }) => ({ from, to, snapshot }))}>Clear all</button>}
        </div>
        {loading && <p role="status" className="loading"><span className="spinner" aria-hidden="true"/>
          <span>Loading spend and forecast</span><span className="elapsed" aria-hidden="true">{seconds}s</span></p>}
        {message && failedFilters && <details className="error"><summary>Cost data could not be loaded · View error details</summary><p>{message}</p></details>}
        {message && !failedFilters && <p className="error" role="alert">{message} {native && message.startsWith('Your Oracle') &&
          <a href={new URL('./', document.baseURI).href}>Sign in again</a>}</p>}
        {showingResult && <>
          {result.snapshotAsOf && <p className="coverage" role="status">
            Saved dashboard for {result.snapshotFrom || renderedFilters.from} through {result.snapshotTo || renderedFilters.to}.
            {' '}Built {new Date(result.snapshotAsOf).toLocaleString()}.
          </p>}
          {result.tagCoverage && (!result.tagCoverage.known || result.tagCoverage.unknown > 0) &&
            <p className="coverage" role="status">{result.tagCoverage.known
              ? 'Some charges in this range lack defined-tag data. The charts include only charges with a recorded matching tag.'
              : 'No defined-tag data is available for the selected dates and filters.'}</p>}
          <UnmappedCharges onActivity={onActivity} rows={result.unmappedCharges} tenancies={result.unmappedTenancies} currency={currency} OcidLabel={OcidLabel}/>
          {Object.keys(result.currencyTotals || {}).some(unit => unit !== currency) && <p className="coverage">
            Charts show {currency} spend. Other reported totals are shown separately
            {Object.entries(result.currencyTotals).filter(([unit]) => unit !== currency)
              .map(([unit, value]) => ` · ${unit} ${money(value, unit)}`)}.
          </p>}
          {result.availableDays.length !== result.requestedDays &&
            <p className="coverage">Report data is available for {result.availableDays.length} of {result.requestedDays} selected billing days.</p>}
        </>}
        <ChartLayout loading={loading} cards={showingResult ? {
          daily: { content: <DailySpend rows={charts.day || []}
              availableDays={result.availableDays} currency={currency}
              onSelect={selectDay} hourly={result.hourly}/> },
          tenancy: { content: <Tenancies rows={charts.tenancy || []} currency={currency}
              selected={chartSelection('tenancy')} onSelect={value => toggle('tenancy', value)}/> },
          service: { subtitle: 'Top 10 services',
            content: <Horizontal onActivity={onActivity} rows={charts.service || []} currency={currency} display={serviceName}
              selected={chartSelection('service')} onSelect={value => toggle('service', value)}/> },
          resource: { subtitle: 'Select a resource name to open OCI Console search',
            content: <Resources onActivity={onActivity} rows={charts.resource || []} OcidLabel={OcidLabel}
              details={result.resourceDetails || {}} currency={currency} fallbackRegion={chartSelection('region')[0]}
              selected={renderedFilters?.resourceOcid ? [renderedFilters.resourceOcid] : chartSelection('resource')}
              onSelect={value => filters.resourceOcid ? applyResourceOcid('') : toggle('resource', value)}/> },
          region: { content: <Donut values={result.breakdowns?.region || {items: charts.region || []}} currency={currency}
              selected={chartSelection('region')} onSelect={value => toggle('region', value)}/> },
          budget: { content: (renderedFilters?.resourceOcid || renderedFilters?.tagNamespace)
            ? <p className="empty">Budget forecasts are scoped to tenancies and compartments.</p>
            : <Budget rows={result.budgets || []} asOf={result.budgetAsOf}/> },
          compartment: { subtitle: chartSelection('compartment').length
              ? 'Direct spend per path within the selected hierarchy'
              : 'Top-level paths include descendant spend',
            content: <Donut onActivity={onActivity} values={result.breakdowns?.compartment || {items: charts.compartment || []}} currency={currency}
              selected={chartSelection('compartment')} onSelect={value => toggle('compartment', value)}/> },
        } : null}/>
      </>}
      {!signedIn && message && <p className="error" role="alert">{message}</p>}
    </Container>
  </>;
}
