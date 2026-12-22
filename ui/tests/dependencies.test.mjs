import test from "node:test";
import assert from "node:assert/strict";
import {dependencyIndex,relationships,demoResources,drill} from "../src/dependencies.js";

test("dependent traversal avoids loops, shared paths and duplicate attachments",()=>{
  const nodes=[{id:"a",uses:["d"]},{id:"b",uses:["a","a"]},{id:"c",uses:["a"]},{id:"d",uses:["b","c"]}];
  const {direct,indirect}=relationships(nodes,"a");
  assert.deepEqual(direct.map(n=>n.id),["b","c"]);
  assert.deepEqual(indirect.map(n=>n.id),["d"]);
});
test("the subnet preview separates the load balancer from directly attached instances",()=>{
  const nodes=demoResources();
  const graph=relationships(nodes,"sub");
  assert.equal(graph.direct.length,4);
  assert.deepEqual(graph.indirect.map(n=>n.id),["web"]);
  assert.equal(graph.uses.length,3);
});
test("drilling back restores a previous resource without duplicating the path",()=>{
  const [a,b,c]=demoResources();
  assert.deepEqual(drill([a,b],c),[a,b,c]);
  assert.deepEqual(drill([a,b,c],b),[a,b]);
  assert.deepEqual(drill([a,b,c],a),[a]);
});

test("large groups retain every dependent when drilling through the shared index",()=>{
  const nodes=[{id:"vcn",uses:[]},...Array.from({length:16},(_,i)=>({id:String(i),uses:["vcn"]}))];
  const index=dependencyIndex(nodes);
  assert.equal(relationships(nodes,"vcn",index).direct.length,16);
  assert.deepEqual(relationships(nodes,"15",index).uses,[nodes[0]]);
});
