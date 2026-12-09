export const categoryKey = (value) => value.trim().toLowerCase();

export const parseCategories = (value) => [...new Map(value.split(",").map((label) => label.trim()).filter(Boolean)
  .map((label) => [categoryKey(label), label])).values()];

export const labelsFor = (rule) => (Array.isArray(rule.categories) ? rule.categories : [rule.categories || ""])
  .flatMap(parseCategories).map(label => categoryKey(label) === "oracle best practices" ? "OBP" : label);

export const categoryOptions = (rules) => [...new Map(["CIS", "HIPAA", ...rules.flatMap(labelsFor)]
  .map((label) => [categoryKey(label), label])).values()].sort((a, b) => a.localeCompare(b));

export const hasCategory = (rule, category) => !category || labelsFor(rule).some((label) => categoryKey(label) === category);
