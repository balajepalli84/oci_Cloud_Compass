import React from "react";
import { OcidText } from "./ResourceOcid.jsx";

export default function ChangeValue({ value, side, operation, booleanLabels = false }) {
  const previous = side === "before";
  if (previous && operation === "added") return <span className="change-empty">Field did not exist</span>;
  if (!previous && operation === "removed") return <span className="change-empty">Field was removed</span>;
  if (value === undefined) return <span className="change-empty">{previous ? "No previous value recorded" : "No new value recorded"}</span>;
  if (value === null) return <span className="change-empty">Null value</span>;
  if (typeof value === "boolean" && booleanLabels) return value ? "Yes" : "No";
  let data = value;
  if (typeof value === "string") {
    const text = value.trim();
    if (!text) return <span className="change-empty">{value.length ? "Whitespace only" : "Empty text"}</span>;
    if (/^[{\[]/.test(text)) {
      try { data = JSON.parse(text); } catch { /* Preserve text which is not valid JSON. */ }
    }
  }
  return typeof data === "object" ? <pre className="change-json"><OcidText value={JSON.stringify(data, null, 2)} /></pre> :
    <OcidText value={String(data)} />;
}
