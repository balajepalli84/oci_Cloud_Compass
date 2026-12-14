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
    summary: "Find buckets that allow public reads. Shows how to list resources and fetch the details of each one.",
    permission: `Allow any-user to read buckets in compartment id ${COMPARTMENT}`,
    code: `    storage = ctx.client(oci.object_storage.ObjectStorageClient)
    namespace = storage.get_namespace().data

    for compartment_id in ctx.compartment_ids:
        for summary in ctx.list_all(storage.list_buckets, namespace, compartment_id):
            # The list response gives the name. Get the bucket to read its access setting.
            bucket = storage.get_bucket(namespace, summary.name).data
            if bucket.public_access_type not in ("ObjectRead", "ObjectReadWithoutList"):
                continue

            yield Violation(
                message="Bucket allows public reads",
                resource_id=bucket.id or f"{namespace}/{bucket.name}",
                resource_name=bucket.name,
                compartment_id=bucket.compartment_id,
                # This evidence appears in the finding's scan history.
                details={
                    "resource_type": "Bucket",
                    "observed_access": bucket.public_access_type,
                    "expected_access": "NoPublicAccess",
                },
            )`,
  },
  {
    label: "Networking",
    summary: "Find subnets configured to allow public IPv4 addresses. Shows how to check a setting returned by a list call.",
    permission: `Allow any-user to inspect subnets in compartment id ${COMPARTMENT}`,
    code: `    network = ctx.client(oci.core.VirtualNetworkClient)

    for compartment_id in ctx.compartment_ids:
        for subnet in ctx.list_all(network.list_subnets, compartment_id):
            # False means the subnet allows public IPv4 addresses on VNICs.
            if subnet.prohibit_public_ip_on_vnic is not False:
                continue

            yield Violation(
                message="Subnet allows public IPv4 addresses",
                resource_id=subnet.id,
                resource_name=subnet.display_name,
                compartment_id=subnet.compartment_id,
                # This evidence appears in the finding's scan history.
                details={
                    "resource_type": "Subnet",
                    "vcn_id": subnet.vcn_id,
                    "cidr_block": subnet.cidr_block,
                    "observed_prohibit_public_ip_on_vnic": subnet.prohibit_public_ip_on_vnic,
                    "expected_prohibit_public_ip_on_vnic": True,
                },
            )`,
  },
  {
    label: "Tags",
    summary: "Use OCI Resource Search to check that each VCN has a Schedule.Anyday tag containing 0 as a comma-separated value.",
    permission: `Allow any-user to inspect vcns in compartment id ${COMPARTMENT}`,
    code: `    # Change these three values to check a different defined tag.
    tag_namespace = "Schedule"
    tag_key = "Anyday"
    required_value = "0"

    search = ctx.client(oci.resource_search.ResourceSearchClient)
    query = oci.resource_search.models.StructuredSearchDetails(
        type="Structured",
        query="query vcn resources",
    )
    compartment_ids = set(ctx.compartment_ids)

    for resource in ctx.list_all(search.search_resources, search_details=query):
        # Search may return VCNs outside the compartments assigned to this scan.
        if resource.compartment_id not in compartment_ids:
            continue

        tags = resource.defined_tags or {}
        namespace_tags = tags.get(tag_namespace) or {}
        tag_value = namespace_tags.get(tag_key)

        if tag_namespace not in tags:
            reason = f"Tag namespace {tag_namespace} is missing"
        elif tag_key not in namespace_tags:
            reason = f"Defined tag {tag_namespace}.{tag_key} is missing"
        elif not isinstance(tag_value, str) or required_value not in tag_value.split(","):
            reason = f"{tag_namespace}.{tag_key} must include {required_value}"
        else:
            continue

        yield Violation(
            message=reason,
            resource_id=resource.identifier,
            resource_name=resource.display_name,
            compartment_id=resource.compartment_id,
            # Send just the tag being checked so it is easy to find in scan history.
            details={
                "resource_type": resource.resource_type,
                "tag": f"{tag_namespace}.{tag_key}",
                "observed_value": tag_value,
                "required_value": required_value,
            },
        )`,
  },
  {
    label: "Compute",
    summary: "Find running Compute instances that still allow legacy instance metadata requests (IMDSv1). Shows how to read a nested setting.",
    permission: `Allow any-user to read instances in compartment id ${COMPARTMENT}`,
    code: `    compute = ctx.client(oci.core.ComputeClient)

    for compartment_id in ctx.compartment_ids:
        instances = ctx.list_all(compute.list_instances, compartment_id, lifecycle_state="RUNNING")
        for instance in instances:
            options = instance.instance_options
            # Report only when the response confirms legacy endpoints are enabled.
            if options is None or options.are_legacy_imds_endpoints_disabled is not False:
                continue

            yield Violation(
                message="Instance allows legacy IMDSv1 requests",
                resource_id=instance.id,
                resource_name=instance.display_name,
                compartment_id=instance.compartment_id,
                # This evidence appears in the finding's scan history.
                details={
                    "resource_type": "Instance",
                    "observed_legacy_imds_endpoints_disabled": options.are_legacy_imds_endpoints_disabled,
                    "expected_legacy_imds_endpoints_disabled": True,
                },
            )`,
  },
];

export function functionTemplate(name, example) {
  return `"""${example.summary}"""

import oci
from guard.plugin_api import Violation, scan_check


def check_resources(ctx):
    # Your check: list in-scope resources and yield one finding per failure.
${example.code}


@scan_check("${name}", scope="regional")
def scan(ctx):
    # Compass calls this once per regional scan task.
    yield from check_resources(ctx)
`;
}

export function FunctionTemplateSteps({ name, validName, Code, download }) {
  return <>
    <li>
      <h3>Choose a Python example</h3>
      <p>Download or copy an example and make your changes in <code>check_resources(ctx)</code>. Keep the <code>scan(ctx)</code> entry point.</p>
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
        <p>All four examples use <code>regional</code>. Compass discovers the tenancy's active compartments and includes all of them by default.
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
          <li><code>details</code> is the evidence you will see in the finding's history. Open the finding, select a scan in <strong>Scan timeline</strong>, and expand <strong>View configuration at this scan</strong>. Send JSON-compatible values that explain the finding, such as the observed setting and the expected value.</li>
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
      {label === "Tags" && <p>OCI Resource Search returns only VCNs the Function has permission to inspect.</p>}
      <Code text={permission} label={`Copy ${label} statement`} />
    </div>)}
  </details>;
}
