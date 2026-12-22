import assert from "node:assert/strict";
import test from "node:test";
import {publicPaths,auditPaths,pathKind,incidentPath,pathsFrom} from "../src/intelligence.mjs";

test("paths require a supported rule and keep audit actors separate from grantees",()=>{
  const item={rule:"AD-004",actor:{principal_name:"operator"},resource_name:"policy"};
  assert.equal(pathKind(item.rule),"Identity");
  assert.equal(incidentPath(item)[0][0],"policy");
  assert.deepEqual(incidentPath({rule:"AD-039"}),[]);
  assert.equal(pathKind("AD-037"),"Network");
  assert.equal(pathKind("AD-021"),"Public storage");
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

test("live inventory draws only branches related to the chosen workload",()=>{
  const rule={id:"sl",type:"Security list",name:"web",uses:["vcn"],publicIngress:[{source:"0.0.0.0/0",traffic:"TCP 443"}]};
  const nodes=[rule,{id:"vcn",type:"VCN",uses:[]},{id:"sub",type:"Subnet",uses:["sl"]},...["one","two"].map(id=>({id,type:"Compute",uses:["sub"]}))];
  assert.equal(publicPaths(nodes)[0].routes.length,2);
  assert.equal(publicPaths(nodes,{id:"one"})[0].routes.length,1);
  assert.equal(publicPaths(nodes,{id:"other"}).length,0);
  assert.equal(publicPaths(nodes,{id:"vcn"})[0].vcn.id,"vcn");
  assert.equal(auditPaths([{rule:"AD-039"},{rule:"AD-021",resource_name:"bucket"}],nodes).length,1);
});
