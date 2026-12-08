# Deploy OCI Cloud Compass

Deploy the prebuilt Compass application through OCI Resource Manager. The stack verifies the application archive from this repository, copies it to a private OCI Object Storage bucket, deploys the Functions and portal, and seeds NoSQL with the starter rules. Deployers do not need to build the UI, create a Terraform variables file, or upload the application ZIP.

- [Anomaly Activity](#anomaly-activity)
- [Before you deploy](#before-you-deploy)
- [Create the stack and verify it](#create-the-stack-and-verify-it)
- [Console inputs](#console-inputs)
- [Advanced Terraform inputs](docs/terraform-inputs.md)

## Before you deploy

1. Choose a compartment for Compass and confirm the tenancy's home region. Check regional headroom for one Functions application, its functions, and up to 20 NoSQL table definitions with the default layout. Oracle NoSQL's table quota and DDL rate limit apply per region. [Functions limits](https://docs.oracle.com/en-us/iaas/Content/Functions/Tasks/functionsviewinglimits.htm) · [NoSQL limits](https://docs.oracle.com/en/cloud/paas/nosql-cloud/dtddt/oracle-nosql-database-cloud-service-limits.html)
2. Confirm the Apply identity can provision the resources in the deployment compartment, create IAM policies in the tenancy root through the home region, and create the OAuth app in the selected Identity Domain if you enable app creation. [Resource Manager IAM](https://docs.oracle.com/en-us/iaas/Content/Security/Reference/resourcemanager_security.htm) · [Compass IAM policies](terraform/iam.tf)
3. Connect Resource Manager to GitHub through a **GitHub configuration source provider**. For this repository, the GitHub server URL is `https://github.com`. Enter the GitHub personal access token into the OCI provider form. Keep it out of the stack variables and repository. Oracle documents the supported token scope and any SSO requirements. [GitHub configuration source provider](https://docs.oracle.com/en-us/iaas/Content/ResourceManager/Tasks/create-csp-github.htm)

## Create the stack and verify it

1. In the target deployment region, open **Resource Manager → Stacks → Create stack**. Select **Source code control system → GitHub**, the GitHub provider, and `balajepalli84/oci_Cloud_Compass`. Set **Branch** to `release`, **Working directory** to `terraform`, and **Terraform version** to **1.5.x**. The Console stack name and stack compartment control where you manage the Resource Manager job. **Compass compartment** in the variables form controls where the application resources are provisioned. [Create a stack from Git](https://docs.oracle.com/en-us/iaas/Content/ResourceManager/Tasks/create-stack-git.htm)
2. Fill in the [Console inputs](#console-inputs). The bundled application deploys automatically. Leave **Start scheduled scans and Audit ingestion** off for the first Apply.
3. Run **Plan**, review the resources, then **Apply** using the reviewed plan. Under **Show advanced options**, set **Maximum number of parallel operations** to **1** for the infrastructure and application deployment. If an Apply partially succeeds, re-plan the same stack so Terraform can reuse resources it already created. [Resource Manager Apply jobs](https://docs.oracle.com/en-us/iaas/Content/ResourceManager/Tasks/create-job-apply.htm)
4. Open **Outputs** on the completed Apply job and follow `admin_url`. Check that sign-in works and that the starter rules appear. `code_bucket` identifies the private release bucket, and `nosql_deployment` describes the stack's scan and ingestion resources.
5. Enable **Start scheduled scans and Audit ingestion** and apply again. Verify the first completed scan. For a home-region deployment with **Include Audit ingestion** enabled, also verify the connector reaches **ACTIVE** and a matching Audit event appears in Activity.

The release uses a checksum-based object name. Terraform can replace the Git-managed object on upgrades. Deployers who intentionally reference a separately managed archive can use the advanced `code_object` input.

## Console inputs

The form asks for compartment, deployment and home regions, resource prefix, identity domain URL, and whether to start ingestion. Application deployment, OAuth app creation, Audit and schedule settings below use their Terraform defaults and are hidden from the form.

Defaults below are for this GitHub stack, including [its Terraform overrides](terraform/stack_override.tf).

### Deployment

| Console field | Terraform input | Default | What to enter |
| --- | --- | --- | --- |
| **Compass compartment** | `compartment_ocid` | Console preselects the stack compartment | Select the compartment that will own the Compass VCNs, Functions, buckets, and NoSQL tables. Use a dedicated compartment for a test stack. |
| **Deployment region** | `region` | Current stack region | Select where the application runs, such as `us-phoenix-1` for **US West (Phoenix)**. The region must be subscribed. |
| **Tenancy home region** | `home_region` | Deployment region when blank | Set the actual home region if it differs from the deployment region. For example, a Phoenix deploy in an Ashburn-home tenancy uses `region=us-phoenix-1` and `home_region=us-ashburn-1`. Terraform writes IAM resources in the home region. |
| **Resource name prefix** | `name_prefix` | `compass` | Use a short prefix starting with a letter, such as `compass-dev`, to distinguish resources in the target environment. Keep it stable after deployment to avoid replacements. |

### Sign-in

| Console field | Terraform input | Default | What to enter |
| --- | --- | --- | --- |
| **Identity Domain URL** | `admin_domain_url` | Required for the default portal | Copy the **Domain URL** from OCI **Identity → Domains → your domain**. Use the HTTPS domain URL, such as `https://idcs-example.identity.oraclecloud.com`, without a path or explicit port. |
| **Create the sign-in application** | `admin_create_app` | On | Keep on to let Terraform create the OAuth application, Vault key and secret as needed, and API Gateway sign-in configuration. Turn off when a domain administrator provides an existing confidential application. |
| **Existing OAuth client ID** | `admin_client_id` | Blank | Required when app creation is off. Enter the OAuth application's **client ID** from the same Identity Domain. The application needs the authorization-code grant and token introspection. |
| **Vault secret OCID** | `admin_client_secret_id` | Blank | Required when app creation is off. Enter the `ocid1.vaultsecret...` identifier of the Vault secret containing the application's client secret. |
| **Vault secret version** | `admin_client_secret_version` | `1` | Enter the exact version that holds the current client secret. Update this field after rotating the secret and apply again. |

When reusing an OAuth application, register the full HTTPS gateway URLs for the paths in `admin_paths` in [admin_auth.tf](terraform/admin_auth.tf) as allowed redirects. Add the full HTTPS `/viewer/signed-out` URL as the logout redirect. For the default single-domain mode, users who are permitted to sign in can view the portal. Administrative changes require membership in the stack administrators group.

### Application release

| Console field | Terraform input | Default | What to enter |
| --- | --- | --- | --- |
| **Deploy the bundled application** | `deploy_application` | On | Keep on for a complete install. Turn off for an infrastructure-only first Apply. On an existing application stack, turning it off can remove the Functions and portal. Review Plan before changing it. |

### Scans and Audit

| Console field | Terraform input | Default | What to enter |
| --- | --- | --- | --- |
| **Start scheduled scans and Audit ingestion** | `activate_ingestion` | Off | Leave off until the portal and starter rules work. Turn on to create the scheduled scan and, when the Audit conditions are met, the Connector Hub connector. |
| **Include Audit ingestion** | `enable_realtime_events` | On | Enables the built-in Audit path only when deployment and home regions match, the application is enabled, and ingestion is on. Leave off for a scan-only deployment. A non-home deployment needs separate Audit setup for continuous monitoring. |
| **Initial scan recurrence** | `schedule_cron` | `0 20 * * *` | Enter a five-field UNIX cron expression. The default is 8 PM daily in the time zone below. |
| **Initial scan time zone** | `schedule_time_zone` | `America/Chicago` | Use an IANA time zone such as `America/Chicago` or `UTC`. After creation, change scan timing or pause the schedule in OCI Resource Scheduler. Terraform preserves edits to the recurrence, time zone, start and end dates, and activation state. |

## Finding status and Audit rechecks

A successful tracked mutation triggers a recheck of existing open resource findings when v3 writes are enabled. Compass reads current configuration and retains the observation time with its evidence. The latest observation determines current status even if an older shard finishes later. A redelivery of the same identified Audit events reuses the saved observation for that resource. Daily scans discover new findings. Anomaly Activity separately records qualifying Audit actions.

Signed-in users can suppress one finding or all matching open findings, edit the comment and optional UTC reopening date, or remove a suppression. Compass saves the actor and timestamp in the history. Admin configuration still requires the administrators group.

For a suppression error, check the HTTP status. **405** means the API Gateway route did not accept the request method. Check the signed-in Admin deployment's POST route for suppression. **403** means the caller lacks permission. Keep write authorization enforced when updating gateway routes.

## Anomaly Activity

Audit detections and registry observations span all retained dates. The Created column shows when Compass saved each record in your browser’s time zone. Open a detection for its original event time. Use Next to browse more records.

With Audit ingestion enabled, open **Anomaly Activity** and select an alert to see its trigger, actor, scope, evidence and review steps. A single firewall change produces the highest applicable network alert. Private CIDRs, rule reordering and unsuccessful calls do not trigger these checks.

| Rule | Severity | Trigger |
| --- | --- | --- |
| AD-027 | High | An internet-wide rule newly allows TCP 22, 3389, 1521 or 5432. |
| AD-036 | Medium | A security list or NSG adds other ingress from `0.0.0.0/0` or `::/0`, including ordinary web traffic. |
| AD-037 | Critical | A change permits all protocols or the entire TCP or UDP destination port range from the internet. |
| AD-038 | High | Newly exposed ports include a monitored sensitive or nonstandard port, such as 445, 2375, 4444, 6379 or 31337, or a contiguous range of at least 1,024 ports. The [port list](function/guard/network_exposure.py) is fixed. |
| AD-039 | High | A successful instance launch reports at least 32 OCPUs, 512 GiB memory, one GPU or a GPU shape. Missing size fields limit coverage. |
| AD-040 | High | One principal launches five distinct instances within ten minutes in one compartment and region. Details include five instance OCIDs, timestamps and Audit event IDs. Retries are deduplicated. Sustained launches can alert again in the next ten-minute interval. |

Coverage follows each regional Audit connector. Firewall updates require comparable before and after rules. These checks compare source CIDRs and destination ports. Confirm routes, public addresses and listening services to establish reachability. For compute alerts, check deployment approvals and instance-pool scaling before escalating. Thresholds are Compass defaults and require no Terraform inputs.

These checks follow the behaviors described in [MITRE Cloud Firewall](https://attack.mitre.org/techniques/T1686/001/) and [Create Cloud Instance](https://attack.mitre.org/techniques/T1578/002/). See [OCI security rules](https://docs.oracle.com/en-us/iaas/Content/Network/Concepts/securityrules.htm) for enforcement scope.

## Deploying updates

Set the Resource Manager Git branch to **release** and working directory to **terraform**. This branch receives the packaged build after the Linux runtime tests pass. In an existing stack, edit the configuration source once to select this branch. Plan, review replacements and IAM changes, then Apply. Warm Functions can briefly serve the preceding build. Keep the last successful release commit for rollback.

For development, edit the Python under `function/` and the UI under `ui/src/`. GitHub builds both on pushes to main. To reproduce the package locally, use the repository sources, Python 3.12, Node with npm, and run `python scripts/build_release.py`. The build installs the locked UI dependencies, downloads SHA-256-pinned Linux x86_64 wheels for Python 3.12 from the package index, then writes the archive and checksum. Update `release/linux-python312.lock` when upgrading runtime dependencies.

Terraform seeds rules.json on first install. Edit existing installation rules in Admin. Daily scans also load the built-in stale registry rule on upgrade. AD-033 uses GetContainerRepository to check the last image push. An empty repository with no push timestamp qualifies 90 days after creation. Results appear by UTC scan date in Anomaly Activity → Container Registry.

All users who authenticate in the configured login domain can view Compass. The stack creates **<name prefix>-administrators** in that domain. Add approved administrators to this group in Identity Domains and have them sign in again. Administrative changes, including privileged access reviews, require group membership in the signed ID token. Authorization follows the lifetime of that token.

## Apply a GitHub update to an existing stack

Open the existing stack in Resource Manager and run **Plan** against the tracked GitHub branch. Check the commit and resource changes, then choose **Apply** with that plan. Reuse the existing compartment, prefix and state. Each changed application archive gets a new checksum-based object name so Terraform updates the Functions. Review any proposed resource replacements before applying.

Enable **Start scheduled scans and Audit ingestion** to create the recurring scan. The default is 8 PM America/Chicago each day. The orchestrator dispatches every eligible compartment and resource type in the configured rule scope using direct collectors. Existing schedules retain operator timing changes made through Resource Scheduler.

## Portal security and upgrades

Deploy the gateway and both HTTP Functions together. Each Function verifies the Identity Domain ID token signature, issuer, audience and expiry, and uses the signed subject for attribution. The gateway supplies the ID token after sign-in. Direct requests without a valid token are rejected. Both Functions need outbound HTTPS access to the configured Identity Domain discovery and public signing-key endpoints. The packaged application no longer implements temporary shared-password sign-in.

Domain-wide access permits the configured domain-member review routes. Group-restricted access relies on the Identity Domain application assignment. Restrict changes to gateway deployments, Function code and Resource Manager stack state to trusted deployers. Code checksums detect mismatches.
The first-party Python modules under [function](function) match the packaged release and can be reviewed directly in Git. The Resource Manager deployment uses the versioned archive.

### Security update and custom check review

Uploads appear under **Admin → Checks written by your team**. A second signed-in administrator must review the source, rule settings and requested policy before approving the submitted file. An existing approved version continues running during review. Existing approvals are carried forward. The isolated runner verifies the active approval again on invocation.

Applying this update replaces the custom Function and gives it a new OCID. Update any externally managed policies referencing the old OCID. The runner has HTTPS access to supported Oracle services in its own region through a service gateway. Custom checks that call other regions or public endpoints need region-local runners or an approved network design before upgrading. The other scan Functions retain their existing network.

V3 pagination uses an OCI Vault secret. By default the stack stores the existing signing key in its regional Vault. With an externally managed identity application, supply an existing regional secret in the deployment compartment using `existing_cursor_secret_id`, or supply the Vault and key. Limit access to Resource Manager state, which contains stack-generated secret values. Redeploy warm Functions when rotating the key.

When home-region ingestion is enabled, successful Function updates, API Gateway changes in the Compass compartment, and object changes in the code bucket generate Anomaly Activity entries. The release verification workflow checks source parity and the archive digest, inventories detectable dependencies, and requests GitHub attestations for the archive and SBOM. Verify provenance using `gh attestation verify release/compass-console-release.zip --repo balajepalli84/oci_Cloud_Compass`. Terraform checks the digest and pins the deployed object version. The workflow inventories a prebuilt archive. Packages stripped of distribution metadata can be absent from its SBOM.
