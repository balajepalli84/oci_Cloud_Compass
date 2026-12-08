const OPS = {
  eq: "equals", ne: "does not equal", in: "is one of", not_in: "is not one of", contains: "contains", not_contains: "does not contain",
  starts_with: "starts with", ends_with: "ends with", gt: "is greater than", gte: "is at least", lt: "is less than", lte: "is at most",
  exists: "is set", not_exists: "is not set", matches: "matches pattern", older_than_days: "is older than (days)", newer_than_days: "is newer than (days)",
};
const NO_VALUE = new Set(["exists", "not_exists"]);
const showVal = (v) => (Array.isArray(v) ? v.join(", ") : v === undefined ? "" : String(v));
const NEST = { any_match: "any entry", all_match: "every entry", none_match: "no entry" };
export function sentence(c) {              // plain-English reading of a condition, including nested ones
  if (!c) return "";
  const wrap = (x) => (x.all || x.any ? `(${sentence(x)})` : sentence(x));
  if (c.all) return c.all.map(wrap).join(" AND ");
  if (c.any) return c.any.map(wrap).join(" OR ");
  if (c.not) return `NOT (${sentence(c.not)})`;
  if (NEST[c.op]) return `${c.attr} has ${NEST[c.op]} where ${sentence(c.where)}`;
  return `${c.attr || "…"} ${OPS[c.op] || c.op}${NO_VALUE.has(c.op) ? "" : " " + (c.value === undefined || c.value === "" ? "…" : showVal(c.value))}`;
}

