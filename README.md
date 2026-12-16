# Deploy OCI Cloud Compass

| What do you want to do? | Open Oracle Resource Manager |
| --- | --- |
| Install Compass in a new tenancy | [![Create the home stack](https://oci-resourcemanager-plugin.plugins.oci.oraclecloud.com/latest/deploy-to-oracle-cloud.svg)](https://cloud.oracle.com/resourcemanager/stacks/create?zipUrl=https://github.com/balajepalli84/oci_Cloud_Compass/releases/latest/download/compass-stack-home-region.zip) |
| Add regional Audit for the first time | [![Create the rollout parent](https://oci-resourcemanager-plugin.plugins.oci.oraclecloud.com/latest/deploy-to-oracle-cloud.svg)](https://cloud.oracle.com/resourcemanager/stacks/create?zipUrl=https://github.com/balajepalli84/oci_Cloud_Compass/releases/latest/download/compass-regional-rollout.zip) |
| Update Compass or add regions to an existing rollout | **[Open existing stacks](https://cloud.oracle.com/resourcemanager/stacks)** |

The create buttons use the latest **published** release. Choose the tenancy's home region. If the core is already installed, use its `regional_audit_deploy_url` output for a matching first rollout. For updates, keep the original stack and bookmark its details page. Review the plan before applying.

[Customer deployment and update guide](docs/UPGRADES.md) · [Release branch](https://github.com/balajepalli84/oci_Cloud_Compass/tree/release) · [Versioned ZIP releases](https://github.com/balajepalli84/oci_Cloud_Compass/releases)

Deploy the prebuilt Compass application through OCI Resource Manager. The stack verifies the application archive from this repository, copies it to a private OCI Object Storage bucket, deploys the Functions and portal, and seeds NoSQL with the starter rules. Deployers do not need to build the UI, create a Terraform variables file, or upload the application ZIP.

- [Anomaly Activity](#anomaly-activity)
- [Before you deploy](#before-you-deploy)
- [Create the stack and verify it](#create-the-stack-and-verify-it)
- [Console inputs](#console-inputs)
- [Update an existing stack](#update-an-existing-stack)
- [Advanced Terraform inputs](docs/terraform-inputs.md)
- [Set up the master, enroll source tenancies, and consume fleet reports](docs/FLEET.md)

## How Compass works

![Compass data flows](docs/flows.png)

[Download the interactive flow diagram](docs/flows.html?raw=1) and open the HTML file in a browser to toggle each flow.

## Deploy from public GitHub without a token

For a new tenancy, use Terraform 1.5.x and keep the working directory at the ZIP root. Open Resource Manager in the tenancy home region for both stages.

1. [Deploy the Compass home core](https://cloud.oracle.com/resourcemanager/stacks/create?zipUrl=https://github.com/balajepalli84/oci_Cloud_Compass/releases/latest/download/compass-stack-home-region.zip). Select the compartment and identity domain. Clear **Run apply**, create the stack, review the plan and apply with parallelism 1. Verify sign-in using `admin_url`. Enable scheduled scans and Audit ingestion on the same stack, and enable FOCUS if needed. Plan and apply again. Copy the stack output `regional_audit_registry_bucket`.
2. Open the core output `regional_audit_deploy_url` to create the **second stack** from the same release. For a new core on the current release, [deploy regional Audit across all subscriptions](https://cloud.oracle.com/resourcemanager/stacks/create?zipUrl=https://github.com/balajepalli84/oci_Cloud_Compass/releases/latest/download/compass-regional-rollout.zip). Keep Resource Manager in the home region, enter the registry bucket, and leave **Limit to specific regions** empty. Plan lists the ordered READY non-home regions. Applying this parent authorizes new resources and recovery of a failed regional relay and creates one isolated Resource Manager child stack per missing region, using the deployment caller's permissions. The parent runs one child job at a time, applies its saved plan, and checks its connector registration before continuing. Use a single rollout stack per core; its private coordinator bucket reserves that role. Allow compartment access for managing Resource Manager stacks and jobs plus the existing relay provisioning permissions.
3. Follow the parent Apply log for region names and child job OCIDs. Existing registered relays are skipped. If a regional Apply fails, the parent checks a fresh plan and retries once when Terraform identifies the failed relay for replacement. To resume an interrupted rollout, replan and reapply the **same parent**. It waits for any interrupted child job and resumes missing regions. Other updates or deletions require individual review. After a new subscription becomes READY, replan and apply the parent to include it. Confirm end-to-end delivery by matching a watched event ID in Compass Activity. Removing a region from the selection, or destroying the parent, preserves the regional child stacks. For decommissioning, destroy each child before the home core. To intentionally manage a single relay yourself, the original **compass-regional-audit.zip** remains available.
4. The first registry-enabled home release (`orm-2c3a0571b6302b997c7db2bfe2e6eb8a27afc3ae`) also works directly with this rollout ZIP. Its old core-output link still opens the single-region form, so use the regional rollout link in step 2. For an earlier home-only installation without a registry, update the **existing home stack** with the home ZIP and apply to create the registry. For upgrades, use matching core and relay release assets. Apply the core first and then update each existing regional stack with its original target region.

Existing single-stack multi-region deployments should keep using [the original multi-region ZIP](https://github.com/balajepalli84/oci_Cloud_Compass/releases/latest/download/compass-stack.zip) to preserve relay ownership. The multi-region coverage instructions below apply to that package.

## Before you deploy

The **home-region ZIP** checks regional capacity during Terraform **Plan**, before a normal Apply can start. The `home_capacity_preflight` output shows additional demand and remaining capacity for Default vaults (when creating one), Functions applications and functions, and provisioned NoSQL read units, write units and storage. Inventory matching uses live resources in their configured compartments and application names. Use a unique Compass prefix for independent installations. Matching inventory does not import resources into a new stack. For recovery, retain the existing stack and its state.

A shortage fails the plan with the region, compartment, limit name, additional units needed and units available. The deployment principal needs permission to list the relevant inventory and **read resource-availability** in the checked compartments, including the tenancy for a combined NoSQL check when splitting tables across compartments. [OCI Limits access](https://docs.oracle.com/en-us/iaas/Content/General/service-limits/overview.htm)

Capacity is a point-in-time check. A NoSQL DDL rate limit applies to requests per minute during Apply; Function archive access is checked when Functions loads the code. A passing capacity check cannot reserve capacity or verify these runtime operations. Use a fresh plan for recovery.

1. Choose a compartment for Compass and confirm the tenancy's home region. Check regional headroom for the main and isolated custom-check Functions applications, their functions, and 17 NoSQL table definitions with the default fresh-install layout. Oracle NoSQL's table quota and DDL rate limit apply per region. [Functions limits](https://docs.oracle.com/en-us/iaas/Content/Functions/Tasks/functionsviewinglimits.htm) · [NoSQL limits](https://docs.oracle.com/en/cloud/paas/nosql-cloud/dtddt/oracle-nosql-database-cloud-service-limits.html)
2. Confirm the Apply identity can provision the resources in the deployment compartment, create IAM policies in the tenancy root through the home region, and create the OAuth app in the selected Identity Domain if you enable app creation. [Resource Manager IAM](https://docs.oracle.com/en-us/iaas/Content/Security/Reference/resourcemanager_security.htm) · [Compass IAM policies](terraform/iam.tf)
3. For Git-backed stacks only, connect Resource Manager to GitHub through a **GitHub configuration source provider**. For this repository, the GitHub server URL is `https://github.com`. Enter the GitHub personal access token into the OCI provider form. Keep it out of the stack variables and repository. Oracle documents the supported token scope and any SSO requirements. [GitHub configuration source provider](https://docs.oracle.com/en-us/iaas/Content/ResourceManager/Tasks/create-csp-github.htm)

## Create the stack and verify it

1. In the target deployment region, open **Resource Manager → Stacks → Create stack**. Select **Source code control system → GitHub**, the GitHub provider, and `balajepalli84/oci_Cloud_Compass`. Set **Branch** to `release`, **Working directory** to `deploy/home` for a new home core or `terraform` for the original single-stack deployment, and **Terraform version** to **1.5.x**. The Console stack name and stack compartment control where you manage the Resource Manager job. **Compass compartment** in the variables form controls where the application resources are provisioned. [Create a stack from Git](https://docs.oracle.com/en-us/iaas/Content/ResourceManager/Tasks/create-stack-git.htm)
2. Fill in the [Console inputs](#console-inputs). The bundled application deploys automatically. Leave **Start scheduled scans and Audit ingestion** off for the first Apply.
3. Run **Plan**, review the resources, then **Apply** using the reviewed plan. Under **Show advanced options**, set **Maximum number of parallel operations** to **1** for the infrastructure and application deployment. If an Apply partially succeeds, re-plan the same stack so Terraform can reuse resources it already created. [Resource Manager Apply jobs](https://docs.oracle.com/en-us/iaas/Content/ResourceManager/Tasks/create-job-apply.htm)
4. Open **Outputs** on the completed Apply job and follow `admin_url`. Check that sign-in works and that the starter rules appear. `code_bucket` identifies the private release bucket, and `nosql_deployment` describes the stack's scan and ingestion resources.
5. Enable **Start scheduled scans and Audit ingestion** and apply again. Verify the first completed scan. For regional Audit with `deploy/home`, create a second Git stack in `deploy/rollout` using the registry output. The original `terraform` stack manages regional delivery directly. For a home-region deployment with **Include Audit ingestion** enabled, also verify the connector reaches **ACTIVE** and a matching Audit event appears in Activity.

The release uses a checksum-based object name. Terraform can replace the Git-managed object on upgrades. Deployers who intentionally reference a separately managed archive can use the advanced `code_object` input.

## Console inputs

**Access scope.** The default allows all authenticated users of the domain to see findings and change finding status. To limit this, clear **Allow all signed-in domain users** and enter the exact **Portal access group**. Administrative operations also require membership in the stack's administrators group. Check group assignment and sign-in in a test tenancy before rollout.

**Identity Domain URL** is the only value you need to type for a standard install. Copy the HTTPS **Domain URL** from **Identity & Security → Domains → your domain**. Confirm the preselected **Compass compartment** and leave **Start scheduled scans and Audit ingestion** off until you verify sign-in.

Fresh stacks skip the unused v3 tables `rollup`, `tenant.run`, and `tenant.admin_log`. On upgrade, Plan lists the deployment compartment’s NoSQL tables and keeps any of these three already present under the stack’s prefix. There is no migration switch. An existing full installation therefore keeps its 20 table definitions.

### Priced FOCUS reports

In the tenancy home region, select **Enable priced Cost Explorer FOCUS feed** for tenancies entitled to Oracle's internal Cost Explorer feed. Select **Start scheduled scans and Audit ingestion** to start the hourly import at minute 02 UTC. The Function streams compressed reports directly from the Cost Explorer bucket into NoSQL. No report upload, staging bucket or dynamic group is required. Oracle's reporting tenancy must allow the Function to read the feed. To verify that access, invoke the focus-ingest Function with `{"operation":"probe-focus"}` and check that both `list` and `get` return true.

For a domain-wide portal, leave `finops_web_bucket` empty to deploy the managed cache. At 12:00 UTC each day the cache Function saves 7-, 14- and 30-day dashboards, rolling billing data, compartment paths and budgets to a private versioned bucket. To initialize it before the first scheduled build, invoke `finops-dashboard-cache` after the first successful import. Presets show their build time and covered dates. Filters and resource searches run on demand. Set `notification_emails` and confirm the OCI subscription to receive Function error and throttle alerts. The standalone cache validator runs hourly at minute 30 when scheduled ingestion is active. Open Admin and expand **Validator errors** for the last check time and recent failures, including retries that recovered. The report is stored separately from the dashboard cache.

A fresh installation adds one provisioned table (18 tables with the default Compass layout and this option enabled). The signed-in FinOps dashboard reads priced day and hour partitions. The first poll prioritizes current reports and starts catch-up seven days before activation. For an existing installation, supplying `finops_data_compartment_id` uses the compatible table named by `finops_table_name`. A configured legacy FinOps web bucket keeps its existing dashboard source while the importer populates isolated priced partitions. Review existing ingestion schedules before enabling another importer against the same table.

### Regional Audit coverage

Deploy the stack in the tenancy home region. Enabling ingestion creates one connector there and one in each other READY subscribed region. Each remote connector watches tenancy Audit including subcompartments, applies the same operation filter as the home connector, and sends batches to a private regional relay Function. The relay invokes the home event handler synchronously and preserves the source region. Findings, Activity and Anomaly Activity are processed centrally.

Leave **Restrict regional Audit coverage** empty for all subscriptions. If IAM denies deployments outside specific regions, enter the permitted region names before Apply. For an existing installation with separately managed relays, exclude those regions until ownership is migrated to avoid duplicate delivery. Review the plan for each regional connector, Functions application, private subnet, NAT gateway, and versioned release bucket. These use regional quotas and can incur charges. Review removals before narrowing coverage. After subscribing to another region, run Plan and Apply again.

**Verify delivery.** Inspect the stack output `audit_connectors_by_region`. For each expected source region, check that its connector is ACTIVE, then match a recent successful watched Audit operation (for example, UpdateBucket) to its event ID and source region in Compass Activity. If the row is missing, check the connector's delivery metrics, regional relay invocation errors and home event Function logs.

Resource Manager supplies the tenancy and deployment region. Terraform reads the tenancy’s region subscriptions to locate its home region for IAM and uses the resource prefix `compass`. Existing stacks keep their configured overrides. See the [advanced input reference](docs/terraform-inputs.md) for custom deployments.

## Update an existing stack

Use the [upgrade procedure](docs/UPGRADES.md) for your existing stack type. A create-stack link is for fresh installs. It cannot identify or update a customer's existing state.

For a partially applied ZIP-backed home core, edit the same stack and upload the updated **compass-stack-home-region.zip**. In **Configure variables → Vault for Compass secrets**, select the existing vault compartment, vault, and enabled AES encryption key to reuse them. To create a Default vault and key, leave the vault and key empty. Preserve the other variables. Save with **Run apply** unchecked, then run a fresh Plan. For a failed vault creation, the reuse plan should omit both the new vault and key while still creating the required Compass secrets. Review any replacements before applying. For a stack that already owns a working vault and key, keep its original selection unless you intend to migrate its secrets.

1. Open the **existing** Resource Manager stack. For Git, keep the **release** branch and the original working directory. For ZIP, upload the matching package to the existing stack. Keep its state and saved variables, including any custom compartment, prefix or region settings.
2. Run a fresh **Plan**. Check the source revision, IAM changes and any resource replacements or deletions. Apply using the reviewed plan.
3. Open the portal from `admin_url`, verify sign-in and check the changed feature. Keep the previous working release revision for recovery.

GitHub builds and verifies the UI and Functions before promoting a release. Terraform verifies the bundled archive, uploads it to the private code bucket and updates the Functions when the archive changes. Users can apply routine releases from the same stack without supplying files or credentials for a separate upload.

## Finding status and Audit rechecks

A successful tracked mutation triggers a recheck of existing open resource findings when v3 writes are enabled. Compass reads current configuration and retains the observation time with its evidence. The latest observation determines current status even if an older shard finishes later. A redelivery of the same identified Audit events reuses the saved observation for that resource. Daily scans discover new findings. Anomaly Activity separately records qualifying Audit actions.

Signed-in users can suppress, resolve or reopen findings, update matching findings in bulk, and edit resource trackers and comments. Suppressions support an optional UTC reopening date. Compass saves the actor and timestamp in the history. Admin configuration still requires the administrators group.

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

## Building a release

For development, edit the Python under `function/` and the UI under `ui/src/`. GitHub builds both on pushes to main. To reproduce the package locally, use the repository sources, Python 3.12, Node with npm, and run `python scripts/build_release.py`. The build installs the locked UI dependencies, downloads SHA-256-pinned Linux x86_64 wheels for Python 3.12 from the package index, then writes the archive and checksum. Update `release/linux-python312.lock` when upgrading runtime dependencies.

Terraform seeds rules.json on first install. Edit existing installation rules in Admin. Daily scans also load the built-in stale registry rule on upgrade. AD-033 uses GetContainerRepository to check the last image push. An empty repository with no push timestamp qualifies 90 days after creation. Results appear by UTC scan date in Anomaly Activity → Container Registry.

All users who authenticate in the configured login domain can view Compass. The stack creates **<name prefix>-administrators** in that domain. Add approved administrators to this group in Identity Domains and have them sign in again. The Admin section and privileged access grant or rejection decisions require membership in this group. Compass checks the verified group claim. When the claim omits the group, Compass can verify direct membership by reading the configured group from the sign-in domain with the Function identity. A failed lookup leaves administrative access disabled.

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

## NIST configuration checks

In Admin, open Configuration and filter by **NIST 800-53**. Mapped CIS checks retain their existing finding IDs. The 41 additional checks evaluate OCI configuration evidence across eight control families. Organization-specific thresholds are Compass defaults. A passing check covers only its stated condition. [Rule reference and CIS crosswalk](docs/NIST_800_53.md).
