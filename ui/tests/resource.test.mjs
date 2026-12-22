import test from "node:test";
import assert from "node:assert/strict";
import { apiAvailable, finishModel, findingMilestones } from "../src/data.js";

test("global resources use the home region regardless of event order", async () => {
  globalThis.window = { location: { protocol: "https:" } };
  globalThis.document = { getElementById: () => ({ textContent: JSON.stringify({ok:true,home_region:"us-phoenix-1"}) }) };
  assert.equal(await apiAvailable(), true);
  const id = "ocid1.compartment.oc1..example";
  const events = ["us-chicago-1", "us-ashburn-1"].map(region => ({region,resource:{id}}));
  for (const rows of [events, [...events].reverse()]) {
    const model = finishModel([], [], {}, rows);
    assert.equal(model.resources.length, 1);
    assert.equal(model.resources[0].region, "us-phoenix-1");
    assert.equal(model.resources[0].resource_type, "compartment");
    assert.equal(model.activity[0].region, rows[0].region);
  }
  const model = finishModel([{resource_id:id,region:"us-chicago-1"}],
    [{resource:{id:"ocid1.user.oc1..example",region:"us-chicago-1"}}], {},
    [{resource:{id:"ocid1.instance.oc1.iad.example"},region:"us-ashburn-1"}]);
  assert.deepEqual(model.resources.map(row=>row.region),["us-phoenix-1","us-phoenix-1","us-ashburn-1"]);
});

test("finding milestones require recorded timestamps", () => {
  const f = {key:"a",rule_id:"R1",firstSeen:"2026-12-01",resolvedAt:"2026-12-17"};
  assert.deepEqual(findingMilestones([f]).map(row=>row.t),[f.firstSeen,f.resolvedAt]);
  assert.deepEqual(findingMilestones([{key:"b",firstSeen:"invalid"}]),[]);
});
