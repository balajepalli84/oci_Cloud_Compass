import React, {useEffect, useState} from "react";

export default function SavedFilters({storageKey, capture, apply}) {
  const [saved,setSaved] = useState(() => {
    try {
      const data = JSON.parse(localStorage.getItem(storageKey));
      if (Array.isArray(data?.views)) return data;
    } catch {}
    return {views:[], selected:""};
  });
  const [name,setName] = useState("");
  const [error,setError] = useState("");
  useEffect(() => {
    const active = saved.views.find(view => view.name === saved.selected);
    if (active) apply(active.filters);
  }, []); // The parent keys this component by account and screen.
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
      {saved.selected && <><button className="btn ghost" onClick={()=>persist(saved.views.map(v=>v.name===saved.selected?{...v,filters:capture()}:v),saved.selected)}>Update saved view</button>
        <button className="btn ghost" onClick={()=>persist(saved.views.filter(v=>v.name!==saved.selected),"")}>Delete saved view</button></>}
    </div>{error && <p role="alert">{error}</p>}
  </details>;
}
