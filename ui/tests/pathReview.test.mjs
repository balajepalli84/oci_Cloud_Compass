import test from "node:test";
import assert from "node:assert/strict";
import {lifecycleEvents,evidenceState,reviewDiff,withLifecycle,resourceTimeline,reviewGroups,preview,handoff,resourceFromPath,mergePathFindings} from "../src/pathReview.mjs";
import {loadExactResource} from "../src/data.js";
import {auditPaths,combinePaths} from "../src/intelligence.mjs";

function setting(id,source) {
  return {key:id+source,live:true,rule:{id},source,traffic:["Web"],target:"Shared name",kind:"Network"};
}

test("combine reviews only for matching control IDs, with impact limited to visible rows",()=>{
  const rows=[setting("first","IPv4"),setting("second","IPv4"),setting("first","IPv6")];
  const groups=reviewGroups(rows);
  assert.equal(groups.length,2);
  assert.equal(groups[0].id,"first");
  assert.match(preview(groups[0],groups),/2 of 3 .*1 would remain/);
  const copy=handoff(groups[0],"region","scope","today");
  assert.match(copy,/IPv4 .*Web\nIPv6 .*Web/);
  assert.ok(!copy.includes("second"));
  const one=reviewGroups(rows.slice(0,1));
  assert.match(preview(one[0],one),/1 of 1/);
});

test("open a group by OCID even with no findings, and never attach another resource's findings",()=>{
  const id="ocid1.networksecuritygroup.oc1.iad.test";
  const node={id,type:"Network security group",name:"Example group",compartment:"c1"};
  const row=resourceFromPath(id,node,"test-region",new Map([["c1","/Example"]]));
  assert.equal(row.compartment_path,"/Example");
  assert.equal(row.resource_type,node.type);
  assert.equal(resourceFromPath("unrelated",node,"",new Map()),null);
  const withRows=rows=>mergePathFindings(row,{parts:{findings:{rows}},failures:{}});
  assert.equal(withRows([]).id,id);
  assert.equal(withRows([]).findingsIncomplete,false);
  assert.equal(withRows([{resource_id:"other"}]).findings.length,0);
  assert.equal(withRows([{resource_id:"other"}]).findingsIncomplete,true);
  assert.equal(withRows([{resource_id:id}]).findings.length,1);
});

test("opening Resource 360 from the diagram only fetches exact findings",async t=>{
  const id="ocid1.networksecuritygroup.oc1.iad.example", requests=[];
  const before=globalThis.window;
  globalThis.window={location:{href:"https://example.test/admin/"}};
  t.after(()=>{if(before===undefined)delete globalThis.window;else globalThis.window=before});
  t.mock.method(globalThis,"fetch",async url=>{
    requests.push(new URL(url).searchParams);
    return Response.json({current:[],rules:{},manual:{},next:null});
  });
  let result;
  await loadExactResource(id,7,new AbortController().signal,x=>{result=x},true);
  assert.deepEqual(result.failures,{});
  assert.equal(requests.length,1);
  assert.equal(requests[0].get("part"),"findings");
  assert.equal(requests[0].get("resource"),id);
});

test("audit evidence stays distinct from current rules and never claims a projected reduction",()=>{
  const history=auditPaths(["AD-001","AD-002","AD-004","AD-006","AD-021","AD-027"].map(rule=>({
    rule,event_id:rule,resource_id:"ocid1.example.oc1..test",resource_name:"Example",title:"Review"
  })),[]);
  const groups=reviewGroups(combinePaths([setting("ocid1.example.oc1..test","IPv4")],history));
  assert.equal(groups.length,7);
  assert.equal(groups[0].live,true);
  assert.equal(new Set(groups.map(g=>g.guide.title)).size,6);
  for(const g of groups.slice(1)){
    assert.match(preview(g,groups),/past event/);
    assert.equal(g.guide.steps.length,3);
    assert.match(handoff(g,"","",""),/Audit event/);
  }
  assert.deepEqual(reviewGroups([]),[]);
});

test("timeline keeps resource boundaries and original inventory read times",()=>{
  const id="ocid1.networksecuritygroup.oc1.iad.sample";
  const audit=(key,time,resource=id)=>({key,item:{event_time:time,resource_id:resource,rule:"AD-027",event_name:key}});
  const live=setting(id,"one");
  live.rule.inventoryAt="2026-12-26T12:30:00Z";
  const groups=reviewGroups([live,setting(id,"two"),audit("later","2026-12-27T10:00:00Z"),
    audit("first","2026-12-26T12:40:00+01:00"),audit("other","2026-12-26T10:00:00Z",id+"x"),audit("missing","")]);
  const points=resourceTimeline(groups,groups[0],"2026-12-28T10:00:00Z");
  assert.deepEqual(points.map(p=>p.title),["first","Inventory read","later"]);
  assert.equal(points[1].time,Date.parse(live.rule.inventoryAt));
});
test("timeline never combines unidentified resources",()=>{
  const groups=["a","b"].map(key=>({rows:[{key,item:{event_time:"2026-12-26T12:00:00Z"}}]}));
  assert.deepEqual(resourceTimeline(groups,groups[1]).map(p=>p.group.rows[0].key),["b"]);
});

test("grouped audit events keep separate timeline markers and ignore duplicate copies",()=>{
  const items=[1,2,2].map(i=>({rule:"AD-001",event_id:String(i),event_time:"2026-12-25T10:0"+i+":00Z",resource_id:"ocid1.group.oc1..sample"}));
  const groups=reviewGroups(combinePaths([],auditPaths(items,[])));
  assert.equal(groups.length,1);
  assert.deepEqual(resourceTimeline(groups,groups[0]).map(p=>p.item.event_id),["1","2"]);
});

test("lifecycle distinguishes discovery from creation and joins linked records once",()=>{
  const id="ocid1.group.oc1..group",resource={id};
  const created={event_id:"a",resource,event_name:"CreateGroup",event_time:"2026-02-01T09:00:00Z"};
  const updated={event_id:"b",resource,event_name:"UpdateGroup",event_time:"2026-02-02T09:00:00Z"};
  const discovery={operation:"CREATED",change_id:"1",resource,changed_at:"2026-02-01T09:05:00Z"};
  const change={operation:"UPDATED",change_id:"2",resource,changed_at:"2026-02-02T09:10:00Z",audit_events:[{event_id:"b"}]};
  const points=withLifecycle([{item:updated,time:Date.parse(updated.event_time)}],id,[created,updated],[discovery,change]);
  assert.deepEqual(points.map(x=>x.label),["Created","First seen","Updated"]);
  assert.equal(points[2].c.change_id,"2");
  assert.equal(points[2].history,undefined);
});

test("lifecycle skips unrelated, suppressed and undated records",()=>{
  const id="group",resource={id},event_time="2026-03-04T09:00:00Z";
  const a={event_time,resource,event_name:"AddUserToGroup"};
  const points=withLifecycle([],id,[a,{...a,ignored:true},{...a,resource:{id:"other"}},{resource}],
    [{resource,suppressed:true,changed_at:event_time}]);
  assert.deepEqual(points.map(x=>x.label),["Changed"]);
});

test("inventory observations never become events and recorded creation dates survive",()=>{
  const at="2026-12-01T12:34:56Z";
  const inventory=[{title:"Inventory read",time:Date.now()}];
  assert.deepEqual(lifecycleEvents(inventory,"r",[],[]),[]);
  const events=lifecycleEvents(inventory,"r",[],[],at);
  assert.equal(events[0].label,"Created");
  assert.equal(evidenceState(events[0],{},{}),"Resource metadata");
  assert.equal(evidenceState(null,{live:true},{error:true}),"Partial evidence");
  assert.equal(evidenceState(null,{live:true},{}),"Configuration observed");
});
test("diff respects ignored paths, hidden values and additions",()=>{
  const diff=reviewDiff({diff:[{path:"ignored[]",after:true},{path:"secret",before:"private"},{path:"logging",op:"added",after:true}]},{ignoredMatches:["ignored"]});
  assert.equal(diff.length,2);
  assert.equal(diff[0].before,"Hidden");
  assert.equal(diff[1].before,"—");
  assert.equal(diff[1].after,"true");
});
