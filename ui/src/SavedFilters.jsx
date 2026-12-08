import React, {useEffect, useState} from "react";

export function CopySearchLink({capture}) {
  const [copied,setCopied] = useState(false);
  const [manual,setManual] = useState("");
  async function share() {
    const {q,sel,days,category,findingView,columns,sort} = capture();
      const url = new URL(location.href);
      url.search = "";
      url.hash = new URLSearchParams({filters:JSON.stringify({q,sel,days,category,findingView,columns,sort})}).toString();
    try {
      await navigator.clipboard.writeText(url.href);
      setCopied(true); setManual("");
    } catch {setManual(url.href);}
  }
  return <><button type="button" className="btn ghost" onClick={share} onBlur={()=>setCopied(false)}>{copied ? "Link copied" : "Copy search link"}</button>
    {manual && <input aria-label="Search link to copy" readOnly value={manual} onFocus={e=>e.target.select()} autoFocus/>}</>;
}

export default function SavedFilters({storageKey, capture, apply, shareFindings=false, shared=null}) {
  const [saved,setSaved] = useState(() => {
    try {
      const data = JSON.parse(localStorage.getItem(storageKey));
      if (Array.isArray(data?.views)) return {views:data.views, defaultName:data.defaultName ?? data.selected ?? ""};
    } catch {}
    return {views:[], defaultName:""};
  });
  const [selected,setSelected] = useState(shared ? "" : saved.defaultName);
  const [makeDefault,setMakeDefault] = useState(false);
  const [name,setName] = useState("");
  const [error,setError] = useState("");
  useEffect(() => {
    if (shareFindings && shared != null) {
      setSelected("");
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
    const active = saved.views.find(view => view.name === saved.defaultName);
    setSelected(active?.name || "");
    if (active) apply(active.filters);
  }, [shared]); // Shared links take precedence over the recipient’s saved default.
  function persist(views, defaultName=saved.defaultName) {
    const next = {views, defaultName};
    try { localStorage.setItem(storageKey, JSON.stringify(next)); }
    catch {setError("The browser could not save these filters."); return false;}
    if(defaultName !== saved.defaultName) try {
      const end=storageKey.lastIndexOf("]");
      const [user,screen]=JSON.parse(storageKey.slice("compass.savedViews.".length,end+1));
      const landing="compass.defaultScreen."+user;
      if(defaultName)localStorage.setItem(landing,screen);
      else if(localStorage.getItem(landing)===screen)localStorage.removeItem(landing);
      if(screen==="anomalies" && defaultName)localStorage.setItem(landing+".anomalyView",storageKey.slice(end+2));
    } catch {}
    setSaved(next); setError(""); return true;
  }
  return <details className="saved-filters"><summary>Saved filters{selected ? " · "+selected : ""}</summary>
    <div className="saved-filter-controls">
      <label>Saved view <select value={selected} onChange={e=>{
        const view=saved.views.find(v=>v.name===e.target.value);
        setSelected(view?.name || "");
        if(view)apply(view.filters);
      }}><option value="">Choose a view</option>{saved.views.map(v=><option key={v.name} value={v.name}>{v.name}{v.name===saved.defaultName ? " (default)" : ""}</option>)}</select></label>
      <label>Filter name<input aria-label="New filter name" placeholder="Name these filters" maxLength={64} value={name} onChange={e=>setName(e.target.value)}/></label>
      <label className="saved-default-option"><input type="checkbox" checked={makeDefault} onChange={e=>setMakeDefault(e.target.checked)}/> Make new view my default</label>
      <button className="btn ghost" disabled={!name.trim()} onClick={()=>{
        const label=name.trim();
        if(saved.views.some(v=>v.name===label)){setError("Choose a different name or update the selected view.");return;}
        if(persist([...saved.views,{name:label,filters:capture()}],makeDefault ? label : saved.defaultName)){
          setSelected(label);setName("");setMakeDefault(false);
        }
      }}>Save view</button>
      {selected && <><button className="btn ghost" onClick={()=>persist(saved.views.map(v=>v.name===selected?{...v,filters:capture()}:v))}>Update saved view</button>
        <button className="btn ghost" onClick={()=>persist(saved.views,selected===saved.defaultName?"":selected)}>{selected===saved.defaultName?"Remove default":"Set as default"}</button>
        <button className="btn ghost" onClick={()=>{if(persist(saved.views.filter(v=>v.name!==selected),saved.defaultName===selected?"":saved.defaultName))setSelected("");}}>Delete saved view</button></>}
    </div>{error && <p role="alert">{error}</p>}
  </details>;
}
