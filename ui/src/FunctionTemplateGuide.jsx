const COMPARTMENT = "ocid1.compartment.oc1..REPLACE_WITH_COMPARTMENT_OCID";

const context = [
  ["ctx.region", "Region of this call, such as us-ashburn-1. Read it when your logic needs to know where it is running."],
  ["ctx.home_region", "The tenancy's home region."],
  ["ctx.tenancy_id", "The tenancy OCID."],
  ["ctx.rule_id", "The ID of the rule that launched this check."],
  ["ctx.settings", "A dictionary from Advanced settings → Function input. With input1 in the JSON, read it with ctx.settings.get(\"input1\")."],
  ["ctx.compartment_ids", "Compass lists all active compartments in the tenancy by default. This value holds the compartments for the current call."],
  ["ctx.tree", "The compartment data available to this call."],
  ["ctx.client(ClientClass, region=None)", "Creates an OCI client using the Function's credentials. It uses the current scan region by default."],
  ["ctx.list_all(list_call, ...)", "Runs an OCI list call and gathers all pages."],
  ["ctx.compartment_path(compartment_id)", "Returns a compartment's display path when available."],
  ["ctx.time_remaining()", "Returns the seconds left for this check."],
];

const examples = [
  {
    label: "Object Storage",
    summary: "List Object Storage buckets and report any that permit public access.",
    permission: `Allow any-user to read buckets in compartment id ${COMPARTMENT}`,
    client: "storage = ctx.client(oci.object_storage.ObjectStorageClient)\n    namespace = storage.get_namespace().data",
    list: "ctx.list_all(storage.list_buckets, namespace, compartment_id)",
    item: "summary",
    variables: `storage is the Object Storage client. namespace is the tenancy's
    Object Storage namespace. Each summary supplies a bucket name.
    bucket is the full response with the OCID, name, compartment OCID
    and public_access_type. ObjectRead and ObjectReadWithoutList allow
    public reads.`,
    read: "            bucket = storage.get_bucket(namespace, summary.name).data\n",
    passes: 'bucket.public_access_type not in ("ObjectRead", "ObjectReadWithoutList")',
    name: "bucket.name",
    resource: "bucket",
    idType: "bucket",
    message: "Bucket permits public access",
    failingName: "monthly-reports",
    details: '{"public_access_type": bucket.public_access_type}',
    evidence: '"public_access_type": "ObjectRead"',
  },
  {
    label: "Networking",
    summary: "List virtual cloud networks (VCNs) and report any without tags.",
    permission: `Allow any-user to inspect vcns in compartment id ${COMPARTMENT}`,
    client: "network = ctx.client(oci.core.VirtualNetworkClient)",
    list: "ctx.list_all(network.list_vcns, compartment_id)",
    item: "vcn",
    variables: `network is the Networking client. Each vcn supplies the resource's
    OCID, display name and compartment OCID. The maps defined_tags and
    freeform_tags hold the two types of OCI tags. This example reports
    a VCN when both maps are empty.`,
    read: "",
    passes: "vcn.defined_tags or vcn.freeform_tags",
    name: "vcn.display_name",
    resource: "vcn",
    idType: "vcn",
    message: "VCN has no tags",
    failingName: "shared-network",
    details: '{"tag_count": 0}',
    evidence: '"tag_count": 0',
  },
];

export function functionTemplate(name, example) {
  return `"""Cloud Compass starter for ${example.label}.

Keep the imports and the scan(ctx) entry point. Edit check_resources(ctx)
to list the resources you need and decide which ones fail your rule.
"""

import oci
from guard.plugin_api import Violation, scan_check


def check_resources(ctx):
    """YOUR CHECK — edit this section.

    Compass discovers the tenancy's active compartments and uses all of
    them by default. If the rule limits the scope, Compass supplies only
    compartments in that scope. The starter code uses ctx.compartment_ids
    to list resources. Edit the condition that decides what to report.

    ctx.client uses the Function's credentials and scan region.
    ctx.list_all collects every page of the resource list.

    ${example.variables}
    """
    ${example.client}

    for compartment_id in ctx.compartment_ids:
        for ${example.item} in ${example.list}:
${example.read}            if ${example.passes}:
                continue

            yield Violation(
                message="${example.message}",
                resource_id=${example.resource}.id,
                resource_name=${example.name},
                compartment_id=${example.resource}.compartment_id,
                details=${example.details},
            )


@scan_check("${name}", scope="regional")
def scan(ctx):
    """FRAMEWORK ENTRY POINT — keep this function and its decorator.

    Compass sets the decorator name from the wizard on upload. A regional
    check normally runs in every subscribed region. Use the rule's
    region scope to narrow it. ctx.region tells you which region is
    running this call. Tenancy scope runs once in the home region.
    """
    yield from check_resources(ctx)


"""CTX REFERENCE — use the values and methods your check needs.

${context.map(([name, description]) => `${name}\n    ${description}`).join("\n")}

Advanced settings are optional. If you enter {"input1": "example"} in
Function input, your code can read it with ctx.settings.get("input1").
This starter runs with Advanced settings left blank.
"""


"""EXAMPLE FINDING — ${example.failingName} failed the check.

{
    "message": "${example.message}",
    "resource_id": "ocid1.${example.idType}.oc1.iad.EXAMPLE",
    "resource_name": "${example.failingName}",
    "compartment_id": "ocid1.compartment.oc1..EXAMPLE",
    "details": {
        ${example.evidence}
    }
}

REQUIRED — message explains the problem. resource_id identifies the
resource across scans. Use its OCID when available.

OPTIONAL — resource_name is the searchable label. compartment_id sets
the compartment. details is a dictionary of your own JSON-compatible
evidence shown under Details when you open the finding. severity overrides
the rule's severity. check identifies a sub-check when a single function
reports more than one kind of problem for the same resource.

Each yield sends one finding. A passing resource sends no finding.
"""
`;
}

export function FunctionTemplateSteps({ name, validName, Code, download }) {
  return <>
    <li>
      <h3>Choose a Python example</h3>
      <p>Download one example and edit the section marked <strong>Your check</strong>. Keep the imports and the framework entry point.</p>
      {examples.map((example) => {
        const template = functionTemplate(validName ? name : "my_check", example);
        return <details className="wizard-snippet python-example" key={example.label}>
          <summary>{example.label}</summary>
          <p>{example.summary}</p>
          <button type="button" className="btn" disabled={!validName} onClick={() => download(`${name}.py`, template)}>
            Download {example.label} template
          </button>
          <Code text={template} label="Copy Python" />
        </details>;
      })}
    </li>
    <li>
      <h3>Add your check</h3>
      <p>If you have an existing Python script or OCI handler, move its list calls and conditions into <code>check_resources(ctx)</code>.</p>
      <details className="wizard-snippet">
        <summary>Region, credentials, and scope</summary>
        <p>Use <code>regional</code> for buckets and VCNs. Compass discovers the tenancy's active compartments and includes all of them by default.
          The rule can narrow the scope. The starter code lists resources in the compartments Compass supplies.</p>
        <p><code>ctx.client(...)</code> creates the OCI client with the Function's credentials and the current scan region.
          Give that identity access on the Permissions step.</p>
        <p>Use <code>tenancy</code> for a check that runs once in the home region, such as one that reads a tenancy-wide IAM setting.</p>
      </details>
      <details className="wizard-snippet">
        <summary>What can I use from ctx?</summary>
        <p>Read the values and call the methods your code needs.</p>
        <dl>{context.map(([value, description]) => <div key={value}><dt><code>{value}</code></dt><dd>{description}</dd></div>)}</dl>
      </details>
      <details className="wizard-snippet">
        <summary>What goes into a finding?</summary>
        <p>Yield a <code>Violation</code> for each failed resource. Passing resources produce no finding. <code>print()</code> writes troubleshooting output.</p>
        <ul>
          <li><code>message</code> and <code>resource_id</code> are required. The message explains the problem. The OCID identifies the resource across scans.</li>
          <li><code>resource_name</code> and <code>compartment_id</code> are optional. They supply the friendly resource name and compartment shown in Findings.</li>
          <li><code>details</code> is optional. Supply your own dictionary of JSON-compatible values and they appear under <strong>Details</strong> when you open the finding.</li>
          <li><code>severity</code> optionally overrides the rule's severity. <code>check</code> optionally names a sub-check when one function reports several kinds of problems.</li>
        </ul>
      </details>
    </li>
  </>;
}

export function FunctionTemplatePermissions({ Code }) {
  return <details className="wizard-snippet">
    <summary>Permissions for the Python examples</summary>
    <p>Copy the statement for your example and replace the sample OCID with the compartment your rule reads.
      Cloud Compass limits the grant to its custom-check Function.</p>
    {examples.map(({ label, permission }) => <div key={label}>
      <p><strong>{label}</strong></p>
      <Code text={permission} label={`Copy ${label} statement`} />
    </div>)}
  </details>;
}
