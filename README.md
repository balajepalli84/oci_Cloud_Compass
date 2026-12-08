# Deploy OCI Cloud Compass

## Deploying updates

Set the Resource Manager Git branch to **release** and working directory to **terraform**. This branch receives the packaged build after the Linux runtime tests pass. In an existing stack, edit the configuration source once to select this branch. Plan, review replacements and IAM changes, then Apply. Warm Functions can briefly serve the preceding build. Keep the last successful release commit for rollback.

For development, edit the Python under `function/` and the UI under `ui/src/`. GitHub builds both on pushes to main. To reproduce the package locally, use a full Git checkout, Python 3.12, Node with npm, and run `python scripts/build_release.py`. The build uses the npm lockfile and copies the exact previously qualified Linux dependencies from a checksum-verified Git revision. Dependency upgrades require qualifying a new Linux dependency layer. A zip-only download of the sources lacks the Git object required to rebuild.

Terraform seeds rules.json on first install. Edit existing installation rules in Admin. Daily scans also load the built-in stale registry rule on upgrade. AD-033 uses GetContainerRepository to check the last image push. An empty repository with no push timestamp qualifies 90 days after creation. Results appear by UTC scan date in Anomaly Activity → Container Registry.

All users who authenticate in the configured login domain can view Compass. The stack creates **<name prefix>-administrators** in that domain. Add approved administrators to this group in Identity Domains and have them sign in again. Administrative changes, including privileged access reviews, require group membership in the signed ID token. Authorization follows the lifetime of that token.



Deploy the prebuilt Compass application through OCI Resource Manager. The stack verifies the application archive from this repository, copies it to a private OCI Object Storage bucket, deploys the Functions and portal, and seeds NoSQL with the starter rules. Deployers do not need to build the UI, create a Terraform variables file, or upload the application ZIP.

- [Before you deploy](#before-you-deploy)
- [Create the stack and verify it](#create-the-stack-and-verify-it)
- [Console inputs](#console-inputs)
- [Advanced Terraform inputs](#advanced-terraform-inputs)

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

## Advanced Terraform inputs

These inputs support existing deployments, migration, or operator tuning. Console deployments can keep the defaults. Blank means an empty string, and map and list values use JSON when passed through the Resource Manager API or CLI. Keep secret values in Vault or in the configuration source provider and keep Terraform state out of Git.

### Identity, access, and networking

| Terraform input | Effective default | What it controls |
| --- | --- | --- |
| `tenancy_ocid` | Populated by Resource Manager | Target tenancy and scope for root IAM policies. If deploying via CLI or API without Console defaults, supply the target tenancy OCID explicitly. |
| `oci_config_profile` | `null` | Optional named OCI CLI/SDK config profile for local Terraform. Leave unset in Resource Manager. |
| `create_iam` | `true` | Provisions the stack's root and compartment policies. Set false only when the equivalent policies are managed separately. The current stack scopes its grants to resource identities and does not create dynamic groups. |
| `enable_viewer` | `true` | Creates the viewer and API Gateway. The default configuration redirects viewer users to domain sign-in. The viewer requires the signed-in gateway in both access modes. |
| `enable_admin` | `true` | Creates the signed-in Admin routes. Requires viewer setup. |
| `admin_domain_wide_access` | `true` | Uses one configured Identity Domain for shared portal sign-in. Keep `admin_group_name` and `admin_default_domain_url` blank in this mode. |
| `admin_group_name` | Blank | Display name of the group assigned to a Terraform-created Admin OAuth app in the alternate group-restricted mode. Requires leaving the default single-domain mode. Review the viewer routes before switching. |
| `admin_default_domain_url` | Blank | Legacy second Identity Domain for shared sign-in. Requires a Terraform-managed app and Vault and cannot be combined with `admin_domain_wide_access=true`. |
| `admin_vault_id` | Blank | Reuses an existing Vault for a Terraform-created OAuth app's secret. Blank provisions a Vault. |
| `admin_key_id` | Blank | OCID of the encryption key in the specified Vault. Required with `admin_vault_id` when creating the app secret. |
| `admin_session_hours` | `8` | Maximum sign-in session length in hours before reauthentication. |
| `subnet_id` | Blank | Existing private subnet for the Functions application. It needs egress for OCI endpoints, including other scan regions. Blank creates the Functions VCN, private subnet, NAT gateway, and service gateway. |
| `vcn_cidr` | `10.250.0.0/24` | IPv4 CIDR for the generated Functions VCN and subnet. This applies only when `subnet_id` is blank. |
| `viewer_subnet_id` | Blank | Existing public regional subnet for API Gateway. Blank creates a separate public viewer network. |
| `viewer_vcn_cidr` | `10.251.0.0/24` | IPv4 CIDR for the generated viewer VCN and subnet. Used when `viewer_subnet_id` is blank. |
| `viewer_allowed_cidr` | `0.0.0.0/0` | Source CIDR allowed to reach the generated gateway network on HTTPS. Set an office or VPN range if access should be network-restricted. For an existing subnet, apply the rules in that subnet's own configuration. |
| `freeform_tags` | `{"app":"oci-config-guard"}` | String-to-string tags for stack-created resources that accept free-form tags. |
| `defined_tags` | `{}` | OCI defined-tag map for buckets, using keys like `Finance.CostCenter`. The namespace and key must already exist. |

### Application runtime and scan sizing

| Terraform input | Effective default | What it controls |
| --- | --- | --- |
| `code_object` | Blank | Existing object name in the stack code bucket. A nonempty value overrides the Git-bundled ZIP, so use it only when maintaining a separately supplied archive. |
| `worker_code_object` | Blank | Optional archive override for the worker alone. Falls back to the main application archive. |
| `viewer_code_object` | Blank | Optional archive override for the viewer alone. Falls back to the main application archive. |
| `admin_code_object` | Blank | Optional archive override for the Admin API alone. Falls back to the main application archive. |
| `python_runtime` | `python312.ol9` | OCI managed Python runtime. Keep it compatible with the Python and native wheels in the release ZIP. |
| `runtime_update_mode` | `FUNCTION_UPDATE` | Lets OCI adopt compatible runtime updates when the function is updated. Choose `MANUAL` only when pinning a supported runtime version. |
| `python_runtime_version_id` | Blank | OCI Functions Runtime Version OCID. Provide it with `runtime_update_mode=MANUAL`. |
| `orchestrator_memory_mb` | `1024` | Memory in MB for the scan orchestrator. |
| `worker_memory_mb` | `2048` | Memory in MB per scan worker. This affects the concurrency the region can accommodate. |
| `viewer_memory_mb` | `2048` | Memory in MB for the dashboard viewer function. |
| `viewer_timeout_seconds` | `300` | Synchronous timeout for the viewer function, in seconds. |
| `event_memory_mb` | `512` | Memory in MB for the Audit event handler. Applies when that handler is deployed. |
| `function_timeout_seconds` | `300` | Synchronous timeout in seconds for the orchestrator, worker, and Audit event functions. Detached invocations have their own settings below. |
| `orchestrator_detached_timeout_seconds` | `3600` | Maximum runtime of the detached orchestrator, from 300 to 3,600 seconds. Account for the number of workers it has to dispatch. |
| `worker_detached_timeout_seconds` | `900` | Maximum runtime of each detached worker, from 300 to 3,600 seconds. Tune together with shard size if workers time out. |
| `dispatch_pace_ms` | `500` | Minimum delay between worker starts. Increase it to reduce bursts and throttling at the cost of longer dispatch time. |
| `shard_size` | `100` | Compartments per worker shard for each region and resource type. Smaller shards shorten individual jobs but create more invocations. |
| `full_sweep_hours` | `24` | Hours between full compartment sweeps. Between sweeps, Compass uses OCI Search and prior scan observations to narrow the work. Set `0` for a full sweep every run. |
| `enable_function_logs` | `true` | Creates the Functions log group and invocation log. |
| `log_level` | `DEBUG` | Function log verbosity. Use `INFO` to reduce log volume or `DEBUG` for detailed troubleshooting. |
| `enable_failure_destination` | `true` | Routes detached orchestrator failures and timeouts to the stack's notification topic. |
| `notification_emails` | `[]` | Email subscriptions for the stack's notification topic. Each subscriber must confirm. |
| `notification_slack_urls` | `[]` | Optional Slack webhook subscriptions. Webhook URLs are credentials. Keep them out of Git and restrict access to stack configuration and state. |

### Rules, custom checks, and Audit routing

| Terraform input | Effective default | What it controls |
| --- | --- | --- |
| `rules_file` | `rules.json` | Rules document relative to `terraform`. The initial NoSQL bootstrap seeds rules once and preserves rules already stored in the stack. The document also supplies Audit watch targets for Terraform. |
| `enable_custom_checks` | `true` | Creates the dedicated custom-check function and its upload bucket. |
| `custom_read_policies` | `["read keys in tenancy", "read vaults in tenancy"]` | Read or inspect IAM statement bodies for the custom-check function. Supply only the resource families and scope the checks need, without an `Allow` prefix. |
| `custom_policy_management` | `false` | Lets the Admin function change IAM policies needed by custom checks. When enabled, the grant applies to named custom-check policies in the deployment compartment. The default keeps IAM changes in Terraform. |
| `custom_function_memory_mb` | `256` | Memory in MB for the custom-check function. It runs synchronously with a 300-second timeout. |
| `custom_retention_days` | `14` | Write-once retention in days for uploaded custom-check files. |
| `custom_lock_time` | Blank | Optional RFC 3339 timestamp for irreversibly locking the custom-code retention rule. When setting it, use a time 14–20 days in the future. Leave blank for disposable test stacks. |
| `enable_admin_audit_alerts` | `true` | Configures the Audit preview and connector-update capability in Admin where the connector exists and the gateway route permits the operation. |
| `admin_audit_regions` | `[]` | Optional set of region names for Audit preview and alert delivery. Empty lets the Admin function discover ready subscribed regions. |
| `enable_event_rules` | `false` | Enables OCI Events rules for supported operations in the legacy Object Storage configuration. With the default NoSQL backend, the Audit connector remains the built-in event source. |
| `max_event_types_per_rule` | `50` | Maximum number of event types grouped into each optional OCI Events rule. |
| `extra_event_types` | `[]` | Additional fully qualified OCI Events event types for optional Events rules. |
| `extra_audit_event_names` | `[]` | Additional case-sensitive Audit `data.eventName` values to include in the connector filter. Pair them with rules if an operation should generate an alert. |
| `event_batch_seconds` | `60` | Maximum wait in seconds before Connector Hub passes a batch to the event function. Smaller values can increase invocation frequency. |
| `event_batch_kbs` | `1000` | Batch threshold in KB for the Audit connector, up to 6,144 KB. |
| `enable_connector_log` | `false` | Attempts to provision the connector run log through Terraform. The current module recommends enabling that log from the connector's Console page. |

### Data storage and retention

| Terraform input | Effective default | What it controls |
| --- | --- | --- |
| `data_backend` | `nosql` | Storage backend. Keep NoSQL for this deployment. `object_storage` selects the legacy storage path and changes how configuration and findings are initialized. |
| `nosql_capacity_overrides` | `{}` | Per-table capacity map for base keys `findings`, `history`, `activity`, `config`, and `audit`. Each override specifies `gb`, `read`, `write`, and `mode`. See the base capacity in [nosql.tf](terraform/nosql.tf). |
| `enable_v3_tables` | `true` | Provisions the typed findings, changes, Activity, and rollup tables. |
| `v3_table_prefix` | Derived from `name_prefix` plus `_v3` | Overrides the typed table name prefix. Prefixes use letters, digits, and underscores and must start with a letter. Changing names on a populated stack can require migration. |
| `v3_capacity` | Provisioned per table | Capacity map for v3 top-level `tenant`, `resource`, and `rollup` tables. Provide all three entries when overriding the map. Each entry specifies `gb`, `read`, `write`, and `mode`. Defaults are in [nosql_v3.tf](terraform/nosql_v3.tf). |
| `v3_dual_write` | `true` | Lets workers and the Audit handler write typed v3 rows alongside the existing data representation. |
| `v3_read` | `true` | Lets the viewer, Admin, and orchestrator read typed v3 records. Coordinate any change with the writer and backfill state. |
| `v3_tenant` | `t0000001` | Deployment identifier used in v3 table keys. Use `t` followed by seven lowercase letters or digits. Changing it can make existing records invisible to the new application. |
| `v3_cursor_key` | Generated and retained by Terraform | Hidden cursor-signing override. Leave blank for normal deployments. An explicit override must have at least 32 characters. Rotating it invalidates existing pagination cursors. |
| `enable_page_stores` | `true` | Provisions dedicated page tables and private page data buckets. Requires v3 NoSQL tables. |
| `read_page_stores` | `true` | Enables readers to use the dedicated page stores. |
| `page_table_prefix` | Derived from `name_prefix` plus `_page` | Overrides the dedicated page table prefix. Keep stable after deployment. |
| `page_capacity` | `{}` | Capacity overrides for page keys `findings`, `changes`, `activity`, and `profiles`. Each entry specifies `read`, `write`, and `gb`. See the defaults in [spokes.json](function/guard/db/spokes.json). |
| `nosql_indexed_history` | `true` | Maintains typed indexed history rows. |
| `nosql_indexed_history_ready` | `true` | Allows indexed-history reads. In a migration with existing data, enable this after the historical backfill is verified. |
| `nosql_findings_index_ready` | `false` | Enables the base NoSQL date index for finding queries after compatible writes and any historical backfill. |
| `nosql_current_findings_ready` | `false` | Enables serving premerged current findings after backfilling retained observations. |
| `nosql_replica_regions` | `[]` | Set of secondary OCI regions for Global Active replicas of the base findings, history, and Activity tables. Configure this as a planned storage change. |
| `nosql_regional_writes` | `false` | Allows source-region writes to initialized base NoSQL replicas. Leave off until replication and permissions are verified. |
| `nosql_keep_frozen_schema` | `false` | Retains the frozen schema for eligible base tables after removing the last Global Active replica. |
| `findings_retention_days` | `365` | Findings retention setting passed to the scanner. In legacy Object Storage mode, `0` disables the bucket lifecycle purge. |
| `history_retention_days` | `2555` | Configuration-change history retention setting in days. Also controls the legacy history bucket's write-once duration. |
| `audit_retention_days` | `2555` | Admin Audit retention setting in days. Also controls write-once retention on the Admin Audit bucket or the NoSQL table audit archive. |
| `history_lock_time` | Blank | Optional irreversible retention lock on the legacy history bucket. Use an RFC 3339 timestamp 14–20 days in the future when setting it. |
| `audit_lock_time` | Blank | Optional irreversible retention lock on the legacy Admin Audit bucket. Use an RFC 3339 timestamp 14–20 days in the future when setting it. |
| `nosql_code_retention_days` | `14` | Write-once retention for a separately supplied code archive selected through `code_object`. The Git-managed code bucket allows Terraform to remove a superseded release object. |

### Optional FinOps integration

The embedded tab connects to an existing FinOps pipeline. The default Compass deployment creates neither the source cost-report pipeline nor its tables and buckets.

| Terraform input | Effective default | What it controls |
| --- | --- | --- |
| `finops_web_bucket` | Blank | Name of the private bucket containing FinOps dashboard objects. Set with both bucket compartment inputs and keep the signed-in NoSQL portal enabled. |
| `finops_web_bucket_compartment_id` | Blank | Compartment OCID for the private FinOps dashboard bucket. |
| `finops_budget_bucket_compartment_id` | Blank | Compartment OCID for the existing `Cost_Usage_Reports` bucket containing the budget snapshot. |
| `finops_data_compartment_id` | Compass compartment when blank | Compartment OCID of the existing `FinOpsDashboardFiles` NoSQL table, when it is hosted outside the Compass compartment. |
| `consolidate_root_iam` | `false` | Merges the optional FinOps read grants into the root scanner policy. The default keeps the grants in a separate FinOps policy. |
| `finops_dashboard_url` | Blank | Legacy HTTPS dashboard-link input. This module validates its format but does not wire it into the embedded FinOps tab. |

### FinOps charge storage

Existing deployments read `FinOpsDashboardFiles`. For a new dedicated table, set `create_finops_table=true` and `finops_table_name=FinOpsCharges`. The destination defaults to the Compass compartment. Set the same table and compartment on the external ingestion and refresh Functions. Set `finops_charge_storage=nosql` on Compass and `FINOPS_CHARGE_STORAGE=nosql` on those Functions to skip weekly bucket copies. The default `rolling` preserves existing deployments. Verify migrated rows before switching readers.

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
