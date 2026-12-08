export const exactPath = (path) => path?.replace(/\[\]$/, "");

export const activityCategory = (activity) => activity.base_category || activity.category?.replace(/-(Ignored|Suppressed)$/, "");
export const activityCategoryLabel = (category) => category?.replace(/-Ignored$/, "-Suppressed");

export const activityFields = (activity) => [...new Set([
  ...(activity.ignorable_fields || []), ...(activity.ignored_fields || []),
  ...(activity.audit_diff || []).map(({ path }) => path),
  ...(activity.identity?.fields || []).map(({ path }) => path),
  ...(activity.identity?.address_changed ? ["addresses"] : []),
  ...(["members_added", "members_removed", "members_recorded"].some((key) => activity.identity?.[key]?.length) ? ["members"] : []),
].map(exactPath).filter(Boolean))].sort();

export function currentIgnoredFields(current, transitions) {
  const fields = new Set(current);
  for (const [field, changes] of Object.entries(transitions || {})) {
    const last = changes[changes.length - 1];
    if (!last) continue;
    if (last.ignored) fields.add(field); else fields.delete(field);
  }
  return fields;
}

export function categorizeActivity(activity, ignored) {
  const base = activityCategory(activity);
  const fields = activityFields(activity);
  const matches = fields.filter((path) => ignored.has(path));
  const hidden = matches.length > 0 && matches.length === fields.length;
  return { ...activity, category: hidden ? `${base}-Suppressed` : base, ignored: hidden, ignoredMatches: matches };
}

export function filterActivityFields(activity, ignored) {
  if (!ignored.size) return activity;
  const identity = activity.identity ? { ...activity.identity } : null;
  const auditDiff = (activity.audit_diff || []).filter((row) => !ignored.has(exactPath(row.path)));
  let hidden = (activity.audit_diff || []).length - auditDiff.length;
  if (identity) {
    const fields = (identity.fields || []).filter((field) => !ignored.has(field.path));
    hidden += (identity.fields || []).length - fields.length;
    identity.fields = fields;
    if (ignored.has("addresses") && identity.address_changed) {
      delete identity.address_changed;
      hidden++;
    }
    if (ignored.has("members")) {
      const names = ["members_added", "members_removed", "members_recorded"];
      if (names.some((key) => identity[key]?.length)) hidden++;
      for (const key of names) delete identity[key];
    }
  }
  return hidden ? { ...activity, identity, audit_diff: auditDiff, hidden_fields: hidden } : activity;
}

export function filterLinkedActivityChange(change, ignored) {
  if (!change || !ignored.size) return change;
  const diff = (change.diff || []).filter((row) => !ignored.has(exactPath(row.path)));
  const hideStatements = ignored.has("statements") && Array.isArray(change.policy_statements);
  const hidden = (change.diff || []).length - diff.length + Number(hideStatements);
  return hidden ? { ...change, diff, policy_statements: hideStatements ? undefined : change.policy_statements, hidden_fields: hidden } : change;
}

export const firstSeenByScan = (change) => change.operation === "CREATED" && change.time_source !== "audit";

export function activityFeed(events, changes, type) {
  if (type === "configuration") return changes.map((change) => ({ kind: "configuration", change, when: change.changed_at }));
  if (type === "events") return events.map((event) => ({ kind: "event", event, when: event.event_time }));

  const linked = new Map();
  const pairKey = (resource, type, id) => JSON.stringify([resource, type, id]);
  for (const change of changes) {
    const resource = change.resource?.id;
    if (!resource) continue;
    for (const audit of change.audit_events || []) {
      if (audit.event_id) linked.set(pairKey(resource, "event", audit.event_id), change);
      if (audit.request_id) linked.set(pairKey(resource, "request", audit.request_id), change);
    }
  }
  const used = new Set();
  const rows = [...events].sort((a, b) => (Date.parse(b.event_time) || 0) - (Date.parse(a.event_time) || 0)).map((event) => {
    const resource = event.resource?.id;
    const matched = resource && ((event.event_id && linked.get(pairKey(resource, "event", event.event_id))) ||
      (event.request_id && linked.get(pairKey(resource, "request", event.request_id))));
    const change = matched && !used.has(matched) ? matched : undefined;
    if (change) used.add(change);
    return { kind: change ? "linked" : "event", event, change, when: event.event_time };
  });
  for (const change of changes) {
    if (!used.has(change)) rows.push({ kind: "configuration", change, when: change.changed_at });
  }
  return rows;
}
