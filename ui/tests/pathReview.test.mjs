import test from "node:test";
import assert from "node:assert/strict";
import {reviewGroups,preview,handoff} from "../src/pathReview.mjs";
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
