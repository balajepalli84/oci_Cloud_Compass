import assert from "node:assert/strict";
import test from "node:test";
import {apiUrl, folderSource, loadAll} from "../ui/src/data.js";

test("slashless gateway URLs keep the role prefix on data reads", t => {
  for (const role of ["admin", "viewer"]) {
    globalThis.window = {location: {href: `https://example.test/${role}#findings`}};
    assert.equal(apiUrl("api/health"), `https://example.test/${role}/api/health`);
  }
  t.after(() => { delete globalThis.window; });
});

test("an offline folder retains activity without a finding or a change", async () => {
  const id = "ocid1.user.oc1..example";
  const today = new Date().toISOString().slice(0,10);
  const event = {kind:"activity", event_id:"e", event_time:today, resource:{id}, category:"identity"};
  const src = folderSource([{webkitRelativePath:`export/activity/dt=${today}/event.json`,text:async()=>JSON.stringify(event)}]);
  const model = await loadAll(src);
  assert.equal(model.resources[0].id,id);
  assert.equal(model.activity[0].event_id,"e");
});

test("exact OCID search pages only the requested resource and preserves the date window",async t=>{
  const {loadExactResource} = await import("../ui/src/data.js");
  const id="ocid1.user.oc1..example";
  globalThis.window={location:{href:"https://example.test/admin/"}};
  t.after(()=>{delete globalThis.window});
  const parts=[];
  const originalFetch = globalThis.fetch;
  t.after(() => { globalThis.fetch = originalFetch; });
  globalThis.fetch = async url=>{
    const q=new URL(url).searchParams, part=q.get("part");
    assert.equal(q.get("days"),"7");
    parts.push(part);
    if(part==="findings"){
      assert.equal(q.get("resource"),id);
      return Response.json({current:[],rules:{},manual:{},next:q.has("after")?null:{after:"fid"}});
    }
    assert.equal(q.get("by"),"resource");assert.equal(q.get("value"),id);
    return Response.json({rows:[],next:null});
  };
  await loadExactResource(id,7,new AbortController().signal);
  assert.deepEqual(parts.sort(),["activity","changes","findings","findings"]);
});
