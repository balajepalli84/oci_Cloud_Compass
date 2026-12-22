import assert from "node:assert/strict";
import test from "node:test";
import {matchesChange,incidentKey,pathKind,incidentPath,resourceId,pathsFrom} from "../src/intelligence.mjs";

test("paths require a supported rule and keep audit actors separate from grantees",()=>{
  const item={rule:"AD-004",actor:{principal_name:"operator"},resource_name:"policy"};
  assert.equal(pathKind(item.rule),"Identity");
  assert.equal(incidentPath(item)[0][0],"policy");
  assert.deepEqual(incidentPath({rule:"AD-039"}),[]);
  assert.equal(pathKind("AD-037"),"Network");
  assert.equal(pathKind("AD-021"),"Public storage");
});
test("join on audit identity, never infer a change from matching OCID or proximity",()=>{
  const item={event_id:"a",resource_id:"ocid1.instance.oc1.iad.example",rule:"AD-039"};
  assert.equal(matchesChange(item,{audit_events:[{event_id:"a"}]}),true);
  assert.equal(matchesChange(item,{...item,event_id:"b"}),false);
  assert.equal(matchesChange({},{}),false);
  assert.notEqual(incidentKey(item),incidentKey({...item,rule:"AD-040"}));
  assert.equal(resourceId({...item,resource_id:"not-an-id"}),"");
});
test("only explicit network memberships, distinct interfaces and no lateral inference",()=>{
  const nodes=[
    {id:"sl",type:"Security list",uses:[]},{id:"sub",type:"Subnet",uses:["sl"]},
    {id:"nic",type:"VNIC",uses:["sub"]},{id:"other",type:"VNIC",uses:["elsewhere"]},
    {id:"vm",type:"Compute",uses:["nic","sub","other"]},
    {id:"lb",type:"Load balancer",uses:["sub","sub"]},
    {id:"backup",type:"Block volume",uses:["vm"]}];
  assert.deepEqual(pathsFrom(nodes,"sl").map(p=>p.map(n=>n.id)),[["sub","nic","vm"],["sub","lb"]]);
  assert.deepEqual(pathsFrom(nodes,"unrelated"),[]);
});
