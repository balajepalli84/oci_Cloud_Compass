import types from "../../function/compass_finops/search_types.json" with { type: "json" };

// OCI ListResourceTypes names. Querying all resource types disallows alladditionalfields.
const searchTypes = new Set(types);
export function resourceSearchUrl(resource, region) {
  const params = new URLSearchParams();
  const match = /^ocid1\.([a-z0-9_-]+)\.[a-z0-9_-]+\.([a-z0-9_.-]+)$/i.exec(resource);
  const location = match?.[2].split(".")[0];
  const selected = region || (/^[a-z]+-[a-z0-9-]+-\d+$/.test(location) ? location : "");
  if (selected) params.set("region", selected);
  if (match) {
    const kind = match[1].toLowerCase();
    const target = searchTypes.has(kind) ? `${kind} resources return alladditionalfields` : "all resources";
    params.set("sq", `query ${target} where identifier= '${resource}' sorted by timeCreated DESC`);
  } else {
    // Some billing records only have a free-text identifier.
    params.set("q", resource);
  }
  return "https://cloud.oracle.com/search/resources?" + params;
}
