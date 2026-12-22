import test from "node:test";
import assert from "node:assert/strict";
import { resourceSearchUrl } from "../src/resourceSearch.mjs";

const key = "ocid1.key.oc1.ap-mumbai-1.example.testkey";
test("resource links open an exact structured query with additional fields", () => {
  const expected = "https://cloud.oracle.com/search/resources?region=ap-mumbai-1&sq=query+key+resources+return+alladditionalfields+where+identifier%3D+%27" + key + "%27+sorted+by+timeCreated+DESC";
  assert.equal(resourceSearchUrl(key, "ap-mumbai-1"), expected);
  assert.equal(resourceSearchUrl(key), expected);
  for (const type of ["compartment", "user", "policy", "instance", "vcn", "bucket"]) {
    const id = "ocid1." + type + ".oc1..abc";
    const url = new URL(resourceSearchUrl(id, "us-ashburn-1"));
    assert.equal(url.searchParams.get("region"), "us-ashburn-1");
    assert.equal(url.searchParams.get("sq"), "query " + type + " resources return alladditionalfields where identifier= '" + id + "' sorted by timeCreated DESC");
  }
});

test("unlisted types use a valid all-resources query and free text stays outside SQL", () => {
  const id = "ocid1.unlisted.oc1..abc";
  assert.equal(new URL(resourceSearchUrl(id)).searchParams.get("sq"), "query all resources where identifier= '" + id + "' sorted by timeCreated DESC");
  for (const value of ["other billing charge", key + "' &region=x"]) {
    const params = new URL(resourceSearchUrl(value)).searchParams;
    assert.equal(params.get("q"), value);
    assert.equal(params.has("sq"), false);
  }
});
