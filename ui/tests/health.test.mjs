import test from "node:test";
import assert from "node:assert/strict";
import {validatorIssues, scanFollowups, platformIssues} from "../src/health.js";

const at = "2026-12-15T14:30:00Z";
const lastRun = "2026-12-17T12:30:00Z";
const now = Date.parse(lastRun);
const layer = "Importer invocation errors";
const error = {layer, at, first:"ValueError: 2026-12-15 14:04:00+00:00: 2 Error"};

test("old metric rows consolidate without claiming recovery", () => {
  const rows = validatorIssues({lastRun, errors:[error, error]}, now);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].label, "Recovery unconfirmed");
  assert.equal(rows[0].state, "history");
});

test("a clean monitoring window alone cannot verify the import", () => {
  const checks = {[layer]:{passed:true, lastSuccess:lastRun}};
  const report = {lastRun, errors:[error], checks};
  assert.equal(validatorIssues(report,now)[0].state, "attention");
  checks["Priced import markers"] = {passed:true, lastSuccess:at};
  assert.equal(validatorIssues(report,now)[0].label, "Unverified");
  checks["Priced import markers"].lastSuccess = lastRun;
  assert.equal(validatorIssues(report,now)[0].label, "Recovered");
});

test("missing and stale reports show unknown health", () => {
  for (const report of [{}, {lastRun:at}, {readError:"Forbidden"}])
    assert.equal(validatorIssues(report,now)[0].state, "attention");
  assert.deepEqual(validatorIssues(null), []);
});

test("failed access and successful rechecks are distinct", () => {
  const row = {layer:"Compartment budgets", at:lastRun, error:"Forbidden"};
  const report = {lastRun, errors:[row]};
  assert.equal(validatorIssues(report,now)[0].label, "Inaccessible");
  row.recovered = true;
  assert.equal(validatorIssues(report,now)[0].label, "Check passed on retry");
});

test("deletion, unknown scan status and failed event batch", () => {
  const health = [{resolution:"deleted"}, {}, {resolution:"recovered"}];
  assert.deepEqual(scanFollowups({health}).map(x => x.label), ["Deleted","Unverified","Recovered"]);
  assert.equal(platformIssues({event_function:{errors:["failure"]}})[0].state, "attention");
});

test("a later Admin response cannot confirm that the failed change was saved", () => {
  const admin = "Admin invocation errors";
  const checks = {[admin]:{passed:true, lastSuccess:lastRun}};
  const rows = validatorIssues({lastRun,checks,errors:[{...error,layer:admin}]},now);
  assert.equal(rows[0].label,"Later request succeeded");
  assert.match(rows[0].action,/saved/);
});

test("all three cost views must be refreshed after a cache failure", () => {
  const cache = "Cache invocation errors";
  const checks = {[cache]:{passed:true}};
  const report = {lastRun,checks,errors:[{...error,layer:cache}]};
  for (const days of [7,14,30]) {
    assert.equal(validatorIssues(report,now)[0].state,"attention");
    checks[days + "-day dashboard"] = {passed:true,lastSuccess:lastRun};
  }
  assert.equal(validatorIssues(report,now)[0].label,"Recovered");
});

test("dead letters do not hide access failures or mix with recovered records", () => {
  const health = ["inaccessible", undefined, "recovered"].map(resolution => ({resolution, resource_id:"r"}));
  assert.deepEqual(scanFollowups({health}).map(x => x.state), ["dead","attention","history"]);
});

import {reproduction} from "../src/reproduction.js";
test("generate only recognized read operations for matching OCI identifiers", () => {
  const row = {region:"us-ashburn-1", operation:"list_api_keys", resource_id:"ocid1.user.oc1..example"};
  assert.match(reproduction(row), /client.list_api_keys\("ocid1.user.oc1..example"\)/);
  for (const invalid of [{operation:"delete_user"}, {resource_id:'ocid1.user.oc1..x")'}, {region:'x"'} ,{operation:"get_instance"}])
    assert.equal(reproduction({...row,...invalid}), null);
});
