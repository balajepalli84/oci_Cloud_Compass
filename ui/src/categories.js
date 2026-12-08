export const categoryKey = (value) => value.trim().toLowerCase();

export const parseCategories = (value) => [...new Map(value.split(",").map((label) => label.trim()).filter(Boolean)
  .map((label) => [categoryKey(label), label])).values()];

export const labelsFor = (rule) => (Array.isArray(rule.categories) ? rule.categories : [rule.categories || ""])
  .flatMap(parseCategories).map(label => categoryKey(label) === "oracle best practices" ? "OBP" : label);

export const categoryOptions = (rules) => [...new Map(["CIS", "HIPAA", ...rules.flatMap(labelsFor)]
  .map((label) => [categoryKey(label), label])).values()].sort((a, b) => a.localeCompare(b));

export const hasCategory = (rule, category) => !category || labelsFor(rule).some((label) => categoryKey(label) === category);

const bucketForFinding = (key) => {
  let hash = 2166136261;
  for (let i = 0; i < key.length; i++) hash = Math.imul(hash ^ key.charCodeAt(i), 16777619);
  hash ^= hash >>> 16;
  hash = Math.imul(hash, 0x85ebca6b);
  return ((hash ^ (hash >>> 13)) >>> 0) % 100;
};

export function findingCategories(finding, configured) {
  const inherited = configured.filter((category) => !["cis", "hipaa"].includes(categoryKey(category)));
  if (bucketForFinding(finding.key) < 70) return [...inherited, "CIS", "HIPAA"];
  const dataRelated = /database|bucket|volume|storage|vault|secret|key|encrypt|backup|retention|logging/i.test(
    `${finding.resource_type || ""} ${finding.rule_name || ""}`);
  return [...inherited, dataRelated ? "HIPAA" : "CIS"];
}
