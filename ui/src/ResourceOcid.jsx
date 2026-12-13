import {apiUrl} from "./data.js";
import React, { useEffect, useRef, useState } from "react";

export const shortOcid = (id) => (id && id.length > 16 ? `…${id.slice(-10)}` : id || "");
const searchUrl = (id, region) => (id && String(id).startsWith("ocid1.") ? `https://cloud.oracle.com/search/resources?q=${encodeURIComponent(id)}${region ? `&region=${encodeURIComponent(region)}` : ""}` : null);
const ocidPattern = /\b(ocid1\.[a-z0-9_.-]*[a-z0-9])\b/gi;
const validOcid = /^ocid1\.[a-z0-9_-]+\.[a-z0-9_-]+\.[a-z0-9_.-]*[a-z0-9]$/i;
const cache = new Map();
const waiting = new Map();
let idle = null;
let fetching = false;

function labelFor(id, name) {
  return typeof name === "string" && name.trim() && name.trim() !== id && !validOcid.test(name.trim()) ? name.trim() : "";
}

async function flushNames() {
  idle = null;
  for (const [id, listeners] of waiting) if (!listeners.size) waiting.delete(id);
  if (!waiting.size) return;
  fetching = true;
  const batch = [...waiting].slice(0, 20);
  const ids = batch.map(([id]) => id);
  let names = {};
  let ok = false;
  try {
    const query = new URLSearchParams({ part: "ocid-names" });
    ids.forEach(id => query.append("id", id));
    const response = await fetch(apiUrl("api/data?" + query), { credentials: "same-origin" });
    if (response.ok) {
      names = (await response.json()).names || {};
      ok = true;
    }
  } catch { /* The identifier remains usable if a name lookup fails. */ }
  for (const [id, listeners] of batch) {
    const name = labelFor(id, names[id]);
    cache.set(id, { name, expires: Date.now() + (name ? 300000 : ok ? 45000 : 15000) });
    waiting.delete(id);
    listeners.forEach(listener => listener(name));
  }
  while (cache.size > 4096) cache.delete(cache.keys().next().value);
  fetching = false;
  if (waiting.size) idle = setTimeout(flushNames, 45);
}

function useOcidName(id, supplied, ref) {
  const [result, setResult] = useState(null);
  const known = labelFor(id, supplied);
  useEffect(() => {
    if (known || typeof id !== "string" || !validOcid.test(id) || id.length < 20 || id.length > 255 ||
        /(?:EXAMPLE|REPLACE_WITH)/.test(id) || !/^\/(?:admin|viewer)(?:\/|$)/.test(window.location.pathname)) return;
    const cached = cache.get(id);
    if (cached?.expires > Date.now()) {
      setResult({ id, name: cached.name });
      return;
    }
    const listener = name => setResult({ id, name });
    let listeners;
    function enqueue() {
      const fresh = cache.get(id);
      if (fresh?.expires > Date.now()) {
        listener(fresh.name);
        return;
      }
      if (!waiting.has(id)) waiting.set(id, new Set());
      listeners = waiting.get(id);
      listeners.add(listener);
      if (!idle && !fetching) idle = setTimeout(flushNames, 45);
    }
    const observer = typeof IntersectionObserver === "function" && ref.current
      ? new IntersectionObserver(entries => {
          if (entries.some(entry => entry.isIntersecting)) {
            observer.disconnect();
            enqueue();
          }
        }, { rootMargin: "100px" })
      : null;
    if (observer) observer.observe(ref.current);
    else enqueue();
    return () => { observer?.disconnect(); listeners?.delete(listener); };
  }, [id, known, ref]);
  return known || (result?.id === id ? result.name : "");
}

function OcidCopy({ id }) {
  const [status, setStatus] = useState("");
  useEffect(() => {
    if (!status) return;
    const timer = setTimeout(() => setStatus(""), 1800);
    return () => clearTimeout(timer);
  }, [status]);
  const copy = async (event) => {
    event.stopPropagation();
    try {
      await navigator.clipboard.writeText(id);
      setStatus("OCID copied");
    } catch { setStatus("Could not copy OCID"); }
  };
  return <button type="button" className="ocid-copy" title={status || "Copy OCID"} aria-label="Copy OCID"
    onClick={copy} onPointerDown={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
    <svg viewBox="0 0 20 20" width="13" height="13" fill="none" stroke="currentColor" strokeWidth="1.55"
      strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {status === "OCID copied" ? <path d="m4 10 4 4 8-8" /> : <>
        <rect x="5" y="4" width="10" height="13" rx="2" />
        <path d="M8 4V3h4v1m-4 5h4m-4 3h4" />
      </>}
    </svg>
    <span className="ocid-copy-status" role="status">{status}</span>
  </button>;
}

export function OcidText({ value }) {
  if (typeof value !== "string") return value;
  const parts = value.split(ocidPattern);
  return parts.map((part, index) => index % 2 ? <ResourceOcid key={index} id={part} /> : part);
}

export default function ResourceOcid({ id, name, region, linked = true, short = false, showName = true }) {
  const ref = useRef(null);
  const displayName = useOcidName(showName ? id : "", name, ref);
  if (!id) return null;
  const url = searchUrl(id, region);
  const value = short ? shortOcid(id) : id;
  return <span className="ocid-value" ref={ref}>{url && linked ? <a className="resource-ocid-link" href={url} onClick={e=>e.stopPropagation()} onKeyDown={e=>e.stopPropagation()}
    target="_blank" rel="noopener noreferrer" title={id}
    aria-label={`Search OCI Console for ${id}`}>
    <span>{value}</span>
    <svg className="resource-ocid-icon" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor"
      strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M10 13.5 14 9.5m-6 6.5-1 1a3 3 0 0 1-4.25-4.25l4-4a3 3 0 0 1 4.25 0m2 6.5a3 3 0 0 0 4.25 0l4-4A3 3 0 0 0 17 7l-1 1" />
    </svg>
  </a> : <span className="mono resource-ocid-text" title={id}>{value}</span>}{url && <OcidCopy id={id} />}
    {showName && displayName && <span className="resource-ocid-name" title={displayName}>{displayName}</span>}</span>;
}
