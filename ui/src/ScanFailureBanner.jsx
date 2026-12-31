import React, { useEffect, useState } from "react";
import { apiUrl } from "./data.js";

export default function ScanFailureBanner() {
  const [failure, setFailure] = useState(null);
  const [dismissed, setDismissed] = useState(() => {
    try { return sessionStorage.getItem("compass.dismissedScan"); } catch { return null; }
  });

  useEffect(() => {
    const controller = new AbortController();
    let timer;
    async function read() {
      try {
        const response = await fetch(apiUrl("api/data?part=scan-outcome"), {
          cache: "no-store", signal: AbortSignal.any([controller.signal, AbortSignal.timeout(20000)])
        });
        if (response.ok) {
          const outcome = await response.json();
          if (!controller.signal.aborted) setFailure(outcome?.failure ? outcome : null);
        }
      } catch { /* Retain the last confirmed outcome until the next successful read. */ }
      if (!controller.signal.aborted) timer = setTimeout(read, 120000);
    }
    read();
    return () => { controller.abort(); clearTimeout(timer); };
  }, []);

  if (!failure || dismissed === failure.at) return null;
  const dismiss = () => {
    setDismissed(failure.at);
    try { sessionStorage.setItem("compass.dismissedScan", failure.at); } catch { /* memory only */ }
  };
  const reason = failure.failure === "validation" ? "Rule validation failed." :
    failure.failure === "dispatch" ? "Some scan jobs could not start." : "The scanner encountered an error.";
  return <div role="alert" style={{background:"#fff1ef",color:"#842419",borderBottom:"1px solid #efb8b0",
    display:"flex",alignItems:"center",gap:12,padding:"8px 20px",fontSize:14}}>
    <span><strong>Run failed</strong> · {new Date(failure.at).toLocaleString()} · {reason} Results may be out of date.</span>
    <button type="button" aria-label="Dismiss run failure" onClick={dismiss}
      style={{marginLeft:"auto",color:"inherit",background:"transparent",border:0,fontSize:23,cursor:"pointer",padding:"2px 10px"}}>×</button>
  </div>;
}
