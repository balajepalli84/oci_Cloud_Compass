// Built-in demo data so the UI can be explored without any bucket.
import { buildModel } from "./data.js";

const runs = ["20261110T120000Z-a1", "20261110T150000Z-b2", "20261110T180000Z-c3", "20261110T210000Z-d4", "20261111T000000Z-e5"];
const comp = "/Security/rbalajep/nonhsa";
const R = (id, name, type, region = "us-ashburn-1", path = comp) => ({ resource_id: id, resource_name: name, resource_type: type, region, compartment_path: path, compartment_id: "ocid1.compartment." + path.split("/").pop() });
const DESC = {
  "CIS-5.1.1": "Flags buckets that allow public access, so anyone on the internet can read objects without signing in. Why it matters: public buckets are a leading cause of data leaks.",
  "TAG-001": "Flags resources missing the required cost-center and owner tags. Why it matters: untagged resources cannot be charged to a team or traced to an owner.",
  "CIS-2.1": "Flags security lists that allow SSH from anywhere on the internet. Why it matters: an open SSH port exposes every instance in the subnet to attacks.",
  "CIS-4.16": "Flags customer-managed keys whose current version is a year old or more. Why it matters: rotation limits the damage if a key is exposed.",
};
const DEMO_CATEGORIES = (id) => (id.startsWith("CIS-") ? ["CIS", "CIS L1"] : []);
const rule = (id, name, sev) => ({ rule_id: id, rule_name: name, severity: sev, description: DESC[id] });

const defs = [
  { key: "CIS-5.1.1|bkt1", ...rule("CIS-5.1.1", "CIS 5.1.1 Ensure no Object Storage buckets are publicly visible.", "CRITICAL"), ...R("ocid1.bucket.oc1.iad.logs", "app-logs", "object_storage_bucket"), open: [0, 1, 2], resolvedAt: 3, remediation: "Set access_type to NoPublicAccess." },
  { key: "TAG-001|bkt2", ...rule("TAG-001", "Required cost-center and owner tags", "MEDIUM"), ...R("ocid1.bucket.oc1.iad.hist", "cfgguard-history", "object_storage_bucket"), open: [0, 1, 2, 3, 4], message: "Missing tags: defined:Finance.CostCenter, freeform:Owner" },
  { key: "CIS-2.1|sl1", ...rule("CIS-2.1", "CIS 2.1 Ensure no security lists allow ingress from 0.0.0.0/0 to port 22.", "HIGH"), ...R("ocid1.securitylist.oc1.iad.web", "web-sl", "security_list", "us-ashburn-1", "/Network/prod/dmz"), open: [2, 3, 4] },
  { key: "TAG-001|vcn1", ...rule("TAG-001", "Required cost-center and owner tags", "MEDIUM"), ...R("ocid1.vcn.oc1.iad.main", "main-vcn", "vcn"), open: [0, 1], resolvedAt: 2 },
  { key: "CIS-4.16|k1", ...rule("CIS-4.16", "CIS 4.16 Ensure customer created Customer Managed Key (CMK) is rotated at least annually.", "MEDIUM"), ...R("ocid1.key.oc1.iad.k1", "app-key", "kms_key", "us-phoenix-1", "/Security/vault"), open: [1, 2, 3, 4] },
];

const rows = [];
for (const d of defs) {
  const first = runs[d.open[0]];
  for (const i of d.open) rows.push({ ...d, message: d.message || `${d.rule_name}: ${d.resource_name}`, run_id: runs[i], first_seen: first.slice(0, 4) + "-" + first.slice(4, 6) + "-" + first.slice(6, 8) + "T" + first.slice(9, 11) + ":00:00Z", status: i === d.open[0] ? "NEW" : "OPEN" });
  if (d.resolvedAt != null) rows.push({ ...d, run_id: runs[d.resolvedAt], status: "RESOLVED", resolved_at: "2026-11-10T" + runs[d.resolvedAt].slice(9, 11) + ":00:30Z", first_seen: "2026-11-10T12:00:00Z" });
}

const actor = (n, ip = "203.0.113.7") => ({ principal_name: n, principal_id: "ocid1.user.oc1..demo", auth_type: "natv", caller_name: null, ip_address: ip, user_agent: "OCI-Console" });
const ch = (n, op, res, at, who, diff, extra = {}) => ({ schema_version: 1, kind: "change", change_id: "c" + n, seq: n, operation: op, resource: { id: res.resource_id, name: res.resource_name, resource_type: res.resource_type, region: res.region, compartment_id: res.compartment_id, compartment_path: comp }, detected_at: at, run_id: runs[2], changed_at: at, time_source: who ? "audit" : "scan", actor: who ? actor(who) : null, audit_events: who ? [{ event_name: "UpdateSecurityList", event_time: at, principal_name: who }] : [], diff, ...extra });
const changes = [
  ch(1, "CREATED", R("ocid1.user.oc1..jdoe", "jdoe@example.com", "iam_user", "us-ashburn-1"), "2026-11-10T14:02:11Z", "admin@example.com", []),
  ch(2, "CHANGED", R("ocid1.securitylist.oc1.iad.web", "web-sl", "security_list"), "2026-11-10T17:41:03Z", "rbalajep", [
    { path: "ingress_security_rules[]", op: "added", after: { protocol: "6", source: "0.0.0.0/0", tcp_options: { destination_port_range: { min: 22, max: 22 } } } },
    { path: "freeform_tags.app", op: "changed", before: "web", after: "web-tier" }]),
  ch(3, "CHANGED", R("ocid1.bucket.oc1.iad.logs", "app-logs", "object_storage_bucket"), "2026-11-10T20:12:47Z", "rbalajep", [{ path: "public_access_type", op: "changed", before: "ObjectRead", after: "NoPublicAccess" }]),
  ch(4, "DELETED", R("ocid1.key.oc1.iad.old", "old-key", "kms_key", "us-phoenix-1"), "2026-11-10T22:30:00Z", null, [], { last_config: { name: "old-key", lifecycle_state: "PENDING_DELETION" } }),
];

const act = (id, at, cat, op, label, who, rname, rid, details = {}) => ({ schema_version: 1, kind: "activity", event_id: id, event_time: at, category: cat, operation: op, event_name: op, label, actor: actor(who), resource: { id: rid, name: rname }, details });
const activity = [
  act("a1", "2026-11-12T14:05:10Z", "Password & credentials", "CreateOrResetUIPassword", "Console password created or reset", "admin@example.com", "jdoe@example.com", "ocid1.user.oc1..jdoe"),
  act("a2", "2026-11-12T14:20:41Z", "Password & credentials", "UploadApiKey", "API key added", "jdoe@example.com", "jdoe@example.com", "ocid1.user.oc1..jdoe"),
  act("a3", "2026-11-11T21:03:00Z", "IAM policies", "UpdatePolicy", "Policy updated", "rbalajep", "network-admins", "ocid1.policy.oc1..p1", { compartment: "nonhsa" }),
  act("a4", "2026-11-10T17:41:03Z", "Network security", "UpdateSecurityList", "Security list updated", "rbalajep", "web-sl", "ocid1.securitylist.oc1.iad.web"),
];
export const sampleModel = () => {
  const model = buildModel(rows, changes, activity);
  for (const f of model.findings) f.categories = DEMO_CATEGORIES(f.rule_id);   // live data gets these from the rules file
  return model;
};
