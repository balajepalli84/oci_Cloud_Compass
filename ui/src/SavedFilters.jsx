import React, {useEffect, useState} from "react";

export default function SavedFilters({storageKey, capture, apply, shareFindings=false, shared=null}) {
  const [saved,setSaved] = useState(() => {
    try {
      const data = JSON.parse(localStorage.getItem(storageKey));
      if (Array.isArray(data?.views)) return data;
    } catch {}
    return {views:[], selected:""};
  });
  const [name,setName] = useState("");
  const [error,setError] = useState("");
  const [copied,setCopied] = useState(false);
  async function share() {
    try {
      const {q,sel,days,category,findingView,columns,sort} = capture();
      const url = new URL(location.href);
      url.search = "";
      url.hash = new URLSearchParams({filters:JSON.stringify({q,sel,days,category,findingView,columns,sort})}).toString();
      await navigator.clipboard.writeText(url.href);
      setCopied(true); setError("");
    } catch {setError("The link could not be copied. Allow clipboard access and try again.");}
  }
  useEffect(() => {
    if (shareFindings && shared != null) {
      try {
        const v=JSON.parse(shared);
        const strings=obj=>Object.fromEntries(Object.entries(obj || {}).filter(([k,t])=>/^[a-z]+$/i.test(k) && typeof t==="string" && t.length<=512));
        if (!v || typeof v!=="object" || Array.isArray(v)) throw Error();
        apply({q:typeof v.q==="string"?v.q.slice(0,512):"", category:typeof v.category==="string"?v.category:"",
          days:Number.isInteger(v.days)&&v.days>=0&&v.days<=365?v.days:7,
          findingView:["OPEN","RESOLVED","DISABLED","SUPPRESSED"].includes(v.findingView)?v.findingView:"OPEN",
          sel:strings(v.sel), columns:strings(v.columns), sort:typeof v.sort?.key==="string" && [1,-1].includes(v.sort.dir)?v.sort:undefined});
      } catch {setError("This Findings filter link is invalid.");}
      return;
    }
    const active = saved.views.find(view => view.name === saved.selected);
    if (active) apply(active.filters);
  }, [shared]); // Shared links take precedence over the recipient’s saved default.
  function persist(views, selected) {
    const next = {views, selected};
    try { localStorage.setItem(storageKey, JSON.stringify(next)); }
    catch {setError("The browser could not save these filters."); return false;}
    try {
      const end=storageKey.lastIndexOf("]");
      const [user,screen]=JSON.parse(storageKey.slice("compass.savedViews.".length,end+1));
      const landing="compass.defaultScreen."+user;
      if(selected)localStorage.setItem(landing,screen);
      else if(localStorage.getItem(landing)===screen)localStorage.removeItem(landing);
      if(screen==="anomalies" && selected)localStorage.setItem(landing+".anomalyView",storageKey.slice(end+2));
    } catch {}
    setSaved(next); setError(""); return true;
  }
  return <details className="saved-filters"><summary>Saved filters{saved.selected ? " · "+saved.selected : ""}</summary>
    <div className="saved-filter-controls">
      <label>Saved view <select value={saved.selected} onChange={e=>{
        const selected=e.target.value;
        if (persist(saved.views,selected) && selected) apply(saved.views.find(v=>v.name===selected).filters);
      }}><option value="">No default</option>{saved.views.map(v=><option key={v.name}>{v.name}</option>)}</select></label>
      <label>Filter name<input aria-label="New filter name" placeholder="Name these filters" maxLength={64} value={name} onChange={e=>setName(e.target.value)}/></label>
      <button className="btn ghost" disabled={!name.trim()} onClick={()=>{
        const label=name.trim();
        if(saved.views.some(v=>v.name===label)){setError("Choose a different name or update the selected view.");return;}
        if(persist([...saved.views,{name:label,filters:capture()}],label))setName("");
      }}>Save as default</button>
      {shareFindings && <button type="button" className="btn ghost" onClick={share} onBlur={()=>setCopied(false)}>{copied ? "Link copied" : "Copy filter link"}</button>}
      {saved.selected && <><button className="btn ghost" onClick={()=>persist(saved.views.map(v=>v.name===saved.selected?{...v,filters:capture()}:v),saved.selected)}>Update saved view</button>
        <button className="btn ghost" onClick={()=>persist(saved.views.filter(v=>v.name!==saved.selected),"")}>Delete saved view</button></>}
    </div>{error && <p role="alert">{error}</p>}
  </details>;
}
