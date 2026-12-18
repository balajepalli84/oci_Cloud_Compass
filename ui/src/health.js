const minute = 60000;
const dashboards = [7, 14, 30].map(days => days + "-day dashboard");

const guidance = {
  Importer: ["Cost import", "Recent charges may be missing.", "Check the latest priced import. If it is overdue, open the import function’s logs and check billing report access."],
  Cache: ["Dashboard refresh", "Saved cost views may be out of date.", "Check the 7-, 14- and 30-day views. If stale, inspect the daily snapshot function logs."],
  Admin: ["Admin requests", "An admin request may have failed.", "Check whether your change was saved before trying again. If this repeats, review the Admin function logs."],
  "Priced import markers": ["Billing data", "Compass could not verify a recent, readable cost import.", "Check that the hourly importer can read billing reports and write to NoSQL. Verify an import completed in the last six hours."],
  "Compartment paths": ["Compartment names", "Some charges may be missing their compartment path.", "Check the compartment lookup file and permission to read it."],
  "Compartment budgets": ["Budgets", "Budget comparisons may be out of date.", "Check the budget refresh and access to OCI Budgets."],
  "Service cost anomalies": ["Cost anomalies", "Unusual spending may be missing.", "Check the daily refresh and the saved anomaly report."],
};

export function accessProblem(value) {
  return /NotAuthorized|Forbidden|AccessDenied|NotFound|DomainNotFound|\b40[134]\b/i.test(value || "");
}

function describe(layer) {
  const role = layer.replace(/ invocation errors$/, "");
  return guidance[role] || [layer, "This cost view may be incomplete.", "Check the daily snapshot logs and confirm the dashboard can read the saved data."];
}

export function validatorIssues(report, now = Date.now()) {
  if (!report) return [];
  const items = [];
  const last = Date.parse(report.lastRun);
  const overdue = !Number.isFinite(last) || now - last > 90 * minute || last > now + 5 * minute;
  if (report.readError || overdue) {
    items.push({state:"attention", label:report.readError ? "Inaccessible" : "Unverified", title:"Health report",
      impact:"Current billing and function health is unknown.",
      action:report.readError ? "Check Admin read access to the validator report in Object Storage." : "Check the hourly validator schedule and its latest function logs.",
      detail:report.readError, at:report.lastRun});
  }
  const groups = new Map();
  for (const issue of report.errors || []) {
    const list = groups.get(issue.layer) || [];
    list.push(issue);
    groups.set(issue.layer, list);
  }
  const checks = report.checks || {};
  for (const [layer, check] of Object.entries(checks)) {
    if (!check.passed && !groups.has(layer)) groups.set(layer, [{layer, at:report.lastRun}]);
  }
  for (const [layer, rows] of groups) {
    rows.sort((a,b) => Date.parse(b.at) - Date.parse(a.at));
    const latest = rows[0];
    const [name, impact, action] = describe(layer);
    const detail = latest.error || latest.first || "";
    const metric = latest.metric || (layer.endsWith(" invocation errors") && /\d+ (Error|Throttled)\b/.test(detail));
    const throttled = metric && /Throttled/.test(detail) && !/\d+ Error\b/.test(detail);
    const item = {title:name, at:latest.at, rows, impact, action, state:"attention",
      label:throttled ? "Throttled" : accessProblem(detail) ? "Inaccessible" : "Failed"};
    if (throttled) item.action = "Wait for request volume to fall. " + action;
    const check = checks[layer];
    const failedAt = Date.parse(latest.events?.[0]?.at || latest.at);
    const evidence = layer.startsWith("Importer ") ? ["Priced import markers"] :
      layer.startsWith("Cache ") ? dashboards : [layer];
    const verified = evidence.every(key => checks[key]?.passed && Date.parse(checks[key].lastSuccess) > failedAt);
    const later = Date.parse(latest.at) < last;
    if (metric && layer.startsWith("Admin ") && verified) {
      item.state = "history";
      item.label = "Later request succeeded";
      item.impact = "Admin responded successfully afterward. The earlier request may still need review.";
      item.verifiedAt = check.lastSuccess;
    } else if (latest.recovered || (later && check?.passed && !metric) || (metric && verified)) {
      item.state = "history";
      item.label = latest.recovered ? "Check passed on retry" : "Recovered";
      item.impact = latest.recovered ? "The validator repeated this check and it passed." :
        metric ? "Later success verified for " + evidence.map(key => describe(key)[0]).join(", ") + "." : "The latest check passed.";
      item.action = "No action needed for this incident.";
      item.verifiedAt = latest.recovered ? latest.at : metric ?
        new Date(Math.max(...evidence.map(key => Date.parse(checks[key].lastSuccess)))).toISOString() : report.lastRun;
    } else if (later && !check) {
      item.state = "history";
      item.label = "Recovery unconfirmed";
      item.impact = "Earlier failure. A later successful operation has not been verified.";
    } else if (later && metric && check?.passed) {
      item.label = "Unverified";
      item.impact = "No new errors in the last check. Recovery is still unverified.";
    } else if (overdue) {
      item.label = "Last check failed";
    }
    if (layer.endsWith(" invocation errors") && !metric && item.state === "attention") {
      item.title = name + " monitoring";
      item.impact = "Compass could not verify function activity.";
      item.action = "Check the validator’s access to OCI Monitoring and refresh after the next hourly check.";
    }
    items.push(item);
  }
  return items;
}

export function scanFollowups(details) {
  const groups = new Map();
  for (const entry of details?.health || []) {
    const key = [entry.resolution, entry.resource_type, entry.rule_id, entry.operation].join("|");
    if (!groups.has(key)) {
      const inaccessible = entry.resolution === "inaccessible";
      const deleted = entry.resolution === "deleted";
      const resolved = deleted || entry.resolution === "recovered";
      groups.set(key, {title:[entry.resource_type?.replaceAll("_"," "), entry.rule_id || entry.operation].filter(Boolean).join(" · "),
        state:inaccessible ? "dead" : resolved ? "history" : "attention", label:inaccessible ? "Inaccessible" : deleted ? "Deleted" : resolved ? "Recovered" : "Unverified",
        impact:inaccessible ? "Compass could not find the resource during an in-scope scan." : deleted ? "OCI confirmed deletion." : resolved ? "A later scan completed the check." : "A previous scan failed. Compass has not verified this resource since.",
        action:inaccessible ? "Compass retains the evidence and checks again on the next in-scope scan." : resolved ? "No action needed." : "Confirm the resource still exists and is in scope. Check scanner access, then run a full scan.",
        entries:[]});
    }
    groups.get(key).entries.push(entry);
  }
  return [...groups.values()];
}

export function platformIssues(status) {
  const items = [];
  const event = status?.event_function;
  const fn = status?.function_status?.event;
  const failure = fn?.failed;
  const errors = event?.errors || [];
  if (errors.length || failure) {
    const later = !errors.length && Date.parse(event?.at) > Date.parse(failure?.at);
    items.push({title:"Audit events", state:later ? "history" : "attention", label:later ? "Later batch passed" : "Failed",
      at:errors.length ? event.at : failure.at, detail:errors.join("\n") || failure?.error,
      impact:"Some activity or notifications may be missing.", action:"Compare the affected time with OCI Audit and check the event function logs."});
  }
  return items;
}
