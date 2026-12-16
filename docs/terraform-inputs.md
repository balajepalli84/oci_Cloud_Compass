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
| `admin_group_name` | Blank | With domain-wide access disabled, set the exact portal group display name. The managed app requires assignment. Both portal Functions check membership. Administrators also need the stack administrators group. For a customer-managed app, require group assignment and include the group name in signed claims. |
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
| `admin_audit_regions` | `[]` | Optional list of permitted regions for regional connector deployment, Audit preview and alert delivery. Empty covers all READY subscriptions. Home ingestion stays enabled when activated. |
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
| `nosql_capacity_overrides` | `{}` | Per-table capacity map for base keys `findings`, `history`, `activity`, `config`, and `audit`. Each override specifies `gb`, `read`, `write`, and `mode`. See the base capacity in [nosql.tf](../terraform/nosql.tf). |
| `enable_focus_ingestion` | `false` | Enable the internal Cost Explorer feed in the commercial tenancy home region. Set `activate_ingestion` for hourly imports and the 12:00 UTC daily cache build. A domain-wide portal with no external web bucket creates its own private, versioned cache and Function failure alarms. Set `notification_emails` for email delivery. |
| `enable_v3_tables` | `true` | Provisions the active typed tables. Older installations also retain their existing rollup, tenant.run, and tenant.admin_log tables. |
| `v3_table_prefix` | Derived from `name_prefix` plus `_v3` | Overrides the typed table name prefix. Prefixes use letters, digits, and underscores and must start with a letter. Changing names on a populated stack can require migration. |
| `v3_capacity` | Provisioned per table | Capacity map for v3 top-level `tenant`, `resource`, and `rollup` tables. Provide tenant and resource for a new installation. Include rollup when upgrading an installation that already has that table. Each entry specifies `gb`, `read`, `write`, and `mode`. Defaults are in [nosql_v3.tf](../terraform/nosql_v3.tf). |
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

## Deployment and application settings

### Deployment

| Console field | Terraform input | Default | What to enter |
| --- | --- | --- | --- |
| **Compass compartment** | `compartment_ocid` | Console preselects the stack compartment | Select the compartment that will own the Compass VCNs, Functions, buckets, and NoSQL tables. Use a dedicated compartment for a test stack. |
| **Deployment region** | `region` | Current stack region | Select where the application runs, such as `us-phoenix-1` for **US West (Phoenix)**. The region must be subscribed. |
| **Tenancy home region** | `home_region` | Discovered from region subscriptions when blank | Optional override for the actual home region. For example, a Phoenix deploy in an Ashburn-home tenancy uses `region=us-phoenix-1` and `home_region=us-ashburn-1`. Terraform writes IAM resources in the home region. |
| **Resource name prefix** | `name_prefix` | `compass` | Use a short prefix starting with a letter, such as `compass-dev`, to distinguish resources in the target environment. Keep it stable after deployment to avoid replacements. |

### Sign-in

| Console field | Terraform input | Default | What to enter |
| --- | --- | --- | --- |
| **Identity Domain URL** | `admin_domain_url` | Required for the default portal | Copy the **Domain URL** from OCI **Identity → Domains → your domain**. Use the HTTPS domain URL, such as `https://idcs-example.identity.oraclecloud.com`, without a path or explicit port. |
| **Create the sign-in application** | `admin_create_app` | On | Keep on to let Terraform create the OAuth application, Vault key and secret as needed, and API Gateway sign-in configuration. Turn off when a domain administrator provides an existing confidential application. |
| **Existing OAuth client ID** | `admin_client_id` | Blank | Required when app creation is off. Enter the OAuth application's **client ID** from the same Identity Domain. The application needs the authorization-code grant and token introspection. |
| **Vault secret OCID** | `admin_client_secret_id` | Blank | Required when app creation is off. Enter the `ocid1.vaultsecret...` identifier of the Vault secret containing the application's client secret. |
| **Vault secret version** | `admin_client_secret_version` | `1` | Enter the exact version that holds the current client secret. Update this field after rotating the secret and apply again. |

When reusing an OAuth application, register the full HTTPS gateway URLs for the paths in `admin_paths` in [admin_auth.tf](../terraform/admin_auth.tf) as allowed redirects. Add the full HTTPS `/viewer/signed-out` URL as the logout redirect. For the default single-domain mode, users who are permitted to sign in can view the portal. Administrative changes require membership in the stack administrators group.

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
