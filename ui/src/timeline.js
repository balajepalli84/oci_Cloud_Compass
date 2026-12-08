import { activityFeed, firstSeenByScan } from "./activity.js";

export const ROOT_PATH = "/";

export function compartmentPath(event) {
  const raw = [event.compartment_path, event.resource?.compartment_path]
    .map((path) => path?.trim()).find((path) => path && path.toLowerCase() !== "unknown") || "";
  if (!raw || /^\(?root\)?$/i.test(raw) || /^ocid1\.tenancy\./i.test(raw)) return ROOT_PATH;
  const segments = raw.split("/").map((name) => name.trim()).filter(Boolean);
  return segments.length ? "/" + segments.join("/") : ROOT_PATH;
}

export function inCompartment(path, parent, descendants) {
  return path === parent || Boolean(descendants && (parent === ROOT_PATH || path.startsWith(parent + "/")));
}

export function pathLineage(path) {
  const ancestors = [ROOT_PATH];
  for (const part of path.split("/").filter(Boolean)) {
    ancestors.push((ancestors.at(-1) === ROOT_PATH ? "" : ancestors.at(-1)) + "/" + part);
  }
  return ancestors;
}

export const pathName = (path) => path === ROOT_PATH ? "Root" : path.split("/").at(-1);
export const actorName = (event) => event.identity?.actor || event.actor?.principal_name || event.actor?.principal_id || "";
export const timelineUserKey = (event) => event.actor?.principal_id || actorName(event).trim().toLowerCase();

export function timelineUsers(events) {
  const users = new Map();
  for (const event of events) {
    const value = timelineUserKey(event);
    if (!value) continue;
    const name = actorName(event);
    const { principal_name, principal_id, caller_name } = event.actor || {};
    const user = users.get(value) || { value, label: name, aliases: new Set() };
    if (user.label === principal_id && name !== principal_id) user.label = name;
    for (const alias of [name, principal_name, principal_id, caller_name]) {
      if (alias) user.aliases.add(alias);
    }
    users.set(value, user);
  }
  return [...users.values()].map(({ value, label, aliases }) => ({
    value, label, keywords: [...aliases].join(" "),
  })).sort((a, b) => a.label.localeCompare(b.label));
}

export const timelineCategory = (event) => event.base_category || event.category?.replace(/-(Ignored|Suppressed)$/, "") || "Other activity";

export function timelineRecords(events, changes, type, historyDays, now = new Date()) {
  const day = 86_400_000;
  const from = Math.floor(now.getTime() / day) * day - (historyDays - 1) * day;
  const visibleChanges = historyDays ? changes.filter((change) => Date.parse(change.changed_at) >= from) : changes;
  const visibleEvents = historyDays ? events.filter((event) => Date.parse(event.event_time) >= from) : events;
  return activityFeed(visibleEvents, visibleChanges, type).map(({ event, change }) => {
    if (event) return change ? { ...event, linked_configuration: change } : event;
    const firstSeen = firstSeenByScan(change);
    const label = firstSeen ? "First seen by scan" : {
      CREATED: "Resource created", CHANGED: "Configuration updated", DELETED: "Resource deleted",
    }[change.operation] || "Configuration change";
    return {
      event_id: `configuration-${change.change_id}`,
      event_time: change.changed_at,
      label,
      category: "Configuration changes",
      actor: change.actor,
      resource: change.resource,
      source: change.time_source === "audit" ? "configuration-audit" : "configuration-scan",
      configuration_change: change,
    };
  });
}

export function timelineEventDay(event) {
  if (!event.event_time) return "";
  const stamp = new Date(event.event_time);
  if (!Number.isFinite(stamp.getTime())) return "";
  return [stamp.getFullYear(), stamp.getMonth() + 1, stamp.getDate()]
    .map((part) => String(part).padStart(2, "0")).join("-");
}

export function timelineTone(event) {
  const category = timelineCategory(event);
  if (event.configuration_change) return "configuration";
  if (/password|credential/i.test(category)) return "credential";
  if (/polic/i.test(category)) return "policy";
  if (/network/i.test(category)) return "network";
  if (/iam|identity|user|policy|group/i.test(category)) return "identity";
  if (/database/i.test(category)) return "database";
  if (/storage|bucket/i.test(category)) return "storage";
  return "default";
}

const knownNames = {
  securitylist: "Security List", networksecuritygroup: "Network Security Group", autonomousdatabase: "Autonomous Database",
  instance: "Compute Instance", vcn: "Virtual Cloud Network", user: "User", group: "Group", policy: "IAM Policy",
};

export function resourceLabel(event) {
  const resource = event.resource || {};
  if (resource.name && resource.name !== resource.id && !resource.name.startsWith("ocid1.")) return resource.name;
  const kind = resource.resource_type || resource.id?.split(".")[1] || "";
  const label = knownNames[kind.replace(/_/g, "")] || (kind ? kind.replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase()) : "Resource");
  return resource.id ? `${label} (…${resource.id.slice(-6)})` : "Unspecified resource";
}

export function timelineCompartments(events, inventory = []) {
  const paths = new Set([ROOT_PATH]);
  for (const event of events) {
    for (const path of pathLineage(compartmentPath(event))) paths.add(path);
  }
  for (const resource of inventory) {
    for (const path of pathLineage(compartmentPath({ resource }))) paths.add(path);
  }
  return [...paths].sort((a, b) => a.localeCompare(b));
}

export function groupBursts(events, enabled) {
  const groups = [];
  for (const event of events) {
    const resource = event.resource?.id;
    const stamp = Date.parse(event.event_time);
    const signature = JSON.stringify([resource, compartmentPath(event), event.operation || event.label,
      timelineCategory(event), actorName(event), event.actor?.ip_address]);
    const latest = groups.at(-1);
    if (enabled && resource && !event.configuration_change && !latest?.events[0].configuration_change && latest?.signature === signature && Math.abs(latest.stamp - stamp) <= 5 * 60000) {
      latest.events.push(event);
    } else {
      groups.push({ signature, stamp, events: [event] });
    }
  }
  return groups;
}

export function eventChangeSummary(event) {
  const counts = { added: 0, removed: 0, changed: 0 };
  for (const row of event.configuration_change?.diff || event.audit_diff || []) {
    const op = Object.hasOwn(counts, row.op) ? row.op : "changed";
    const side = op === "removed" ? "before" : "after";
    counts[op] += Array.isArray(row[side]) ? Math.max(1, row[side].length) : 1;
  }
  counts.changed += event.identity?.fields?.length || 0;
  if (event.identity?.address_changed) counts.changed++;
  counts.added += event.identity?.members_added?.length || 0;
  counts.removed += event.identity?.members_removed?.length || 0;
  return [
    counts.added ? `+${counts.added} added` : "",
    counts.removed ? `−${counts.removed} removed` : "",
    counts.changed ? `${counts.changed} changed` : "",
  ].filter(Boolean).join(" · ");
}
