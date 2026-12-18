import ResizableTable from "./ResizableTable.jsx";
import writeXlsxFile from "write-excel-file";
import React, { useEffect, useRef, useState } from "react";
import { lookupPage } from "./data.js";

export default function IndexedLookup({ findings, days }) {
  const [field, setField] = useState(findings ? "rule" : "actor");
  const [value, setValue] = useState("");
  const [status, setStatus] = useState("OPEN");
  const [page, setPage] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const request = useRef(0);
  useEffect(() => () => { request.current++; }, []);
  function reset() {
    request.current++;
    setPage(null);
    setError("");
    setBusy(false);
  }
  async function fetchPage(after) {
    const id = ++request.current;
    setBusy(true);
    setError("");
    const params = findings ? { part: "indexed-findings", status, [field]: value.trim() } :
      { part: "activity", days: days || "all", by: field, value: value.trim(), limit: 50 };
    if (after) params.after = after;
    try {
      const next = await lookupPage(params);
      if (request.current === id) setPage(next);
    } catch (e) {
      if (request.current === id) setError(e.message);
    } finally {
      if (request.current === id) setBusy(false);
    }
  }
  async function exportFindings() {
    const id = ++request.current;
    setBusy(true);
    setError("");
    const rows = new Map(), seen = new Set();
    const params = {part: "indexed-findings", status, [field]: value.trim()};
    try {
      do {
        const result = await lookupPage(params);
        if (id !== request.current) return;
        for (const row of result.rows) rows.set(row.key, row);
        params.after = result.after;
        if (params.after && seen.has(params.after)) throw new Error("The search could not advance.");
        seen.add(params.after);
      } while (params.after);
      const data = [["Rule","Severity","Scan status","Resource","Finding key","Compartment"],
        ...Array.from(rows.values(), r => [r.rule, r.severity, r.status, r.name, r.key, r.compartment])];
      await writeXlsxFile(data.map((row, i) => row.map(value => ({type: String, value: value || "",
        ...(i === 0 ? {fontWeight: "bold"} : {})}))), {sheet: "Findings", fileName: "Compass-Field-Findings.xlsx"});
    } catch (e) {
      if (id === request.current) setError(e.message);
    } finally {
      if (id === request.current) setBusy(false);
    }
  }
  const fields = findings ? [["rule", "Rule ID"], ["severity", "Severity"], ["compartment", "Compartment OCID"]] :
    [["actor", "Principal OCID or indexed name"], ["service", "Service"], ["compartment", "Compartment OCID"]];
  return <section className="card"><h2>{findings ? "Current findings by exact field" : "Activity by exact field"}</h2>
    <form onSubmit={e => { e.preventDefault(); fetchPage(""); }}>
      <label>Field <select value={field} onChange={e => { reset(); setField(e.target.value); setValue(""); }}>
        {fields.map(([key, label]) => <option value={key} key={key}>{label}</option>)}</select></label>
      <label> Value <input required maxLength={512} value={value} onChange={e => { reset(); setValue(e.target.value); }} /></label>
      {findings && <label> Scan status <select value={status} onChange={e => { reset(); setStatus(e.target.value); }}>
        <option>OPEN</option><option>RESOLVED</option></select></label>}
      <button className="btn" disabled={busy || !value.trim()}>Search</button>
    </form>
    {error && <p role="alert">{error}</p>}
    {busy && <p role="status">Loading…</p>}
    {page && <><ResizableTable layout={findings ? "lookup-findings" : "lookup-activity"}><thead><tr>{(findings ? ["Rule", "Severity", "Scan status", "Resource"] :
      ["Time", "Operation", "Actor", "Resource"]).map(label => <th key={label}>{label}</th>)}</tr></thead>
      <tbody>{page.rows.map(row => <tr key={row.key || row.event_id}>{(findings ?
        [row.rule, row.severity, row.status, row.name || row.key] :
        [row.event_time, row.operation, row.actor?.principal_name || row.actor?.principal_id, row.resource?.name || row.resource?.id])
        .map((cell, i) => <td key={i}>{cell || "—"}</td>)}</tr>)}</tbody></ResizableTable>
      {findings && <button className="btn" disabled={busy} onClick={exportFindings}>Download field matches as Excel</button>}
      {!page.rows.length && <p>No matches.</p>}
      {page.after && <button className="btn" disabled={busy} onClick={() => fetchPage(page.after)}>Next page</button>}</>}
  </section>;
}
