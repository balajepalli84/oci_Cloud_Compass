variable "tenancy_ocid" {
  type        = string
  description = "Tenancy OCID. Also the compartment for the IAM resources."
}

variable "region" {
  type        = string
  description = "Region where the framework runs (functions, buckets, topic). One deployment scans every subscribed region."
}

variable "data_backend" {
  type        = string
  default     = "object_storage"
  description = "Application storage backend. Use nosql for a new, isolated deployment."
  validation {
    condition     = contains(["object_storage", "nosql"], var.data_backend)
    error_message = "data_backend must be object_storage or nosql."
  }
}

variable "nosql_code_retention_days" {
  type    = number
  default = 14
}

variable "home_region" {
  type        = string
  default     = ""
  description = "Tenancy home region, used for IAM resources. When empty, discover it from the tenancy region subscriptions."
}

variable "compartment_ocid" {
  type        = string
  description = "Compartment that holds the framework's resources."
}

variable "name_prefix" {
  type    = string
  default = "cfgguard"
}

variable "rules_file" {
  type        = string
  default     = "rules.json"
  description = "Rules document inside the stack. It is uploaded to the config bucket on first apply only; afterwards edit the rules by uploading a new rules.json to the config bucket (Terraform will not overwrite it)."
}

variable "schedule_cron" {
  type        = string
  default     = "0 20 * * *"
  description = "Scan recurrence in schedule_time_zone. Defaults to daily at 8 PM."
}

variable "schedule_time_zone" {
  type        = string
  default     = "America/Chicago"
  description = "IANA time zone for the scan schedule."
}

variable "notification_emails" {
  type        = list(string)
  default     = []
  description = "Email addresses subscribed to the default notification topic (each must confirm)."
}

variable "notification_slack_urls" {
  type        = list(string)
  default     = []
  description = "Slack incoming-webhook URLs subscribed to the default topic (OCI Notifications SLACK protocol)."
}

variable "code_object" {
  type        = string
  default     = ""
  description = "Name of the scanner archive (zip) in the code bucket, e.g. scanner-20261109-1200.zip. Leave empty on the first apply (creates buckets, network, topic and the read policy); set it after uploading the zip to create the functions, schedule and IAM. To ship new code or plugins, upload a new zip under a new name and change this value."
}

variable "worker_code_object" {
  type        = string
  default     = ""
  description = "Optional archive for a worker-only release. Defaults to the shared code archive."
}

variable "python_runtime" {
  type        = string
  default     = "python312.ol9"
  description = "Managed Python runtime for the code-only functions."
}

variable "runtime_update_mode" {
  type        = string
  default     = "FUNCTION_UPDATE"
  description = "FUNCTION_UPDATE lets OCI Functions move the function to newer compatible runtime versions; MANUAL pins python_runtime_version_id."
}

variable "python_runtime_version_id" {
  type        = string
  default     = ""
  description = "FunctionsRuntimeVersion OCID. Only needed for runtime_update_mode = MANUAL."
}

variable "orchestrator_memory_mb" {
  type    = number
  default = 1024
}

variable "worker_memory_mb" {
  type    = number
  default = 2048
}

variable "dispatch_pace_ms" {
  type        = number
  default     = 500
  description = "Minimum gap between starting two workers. Higher is gentler on the Functions capacity limit (429 errors) and slower for big scans."
}

variable "function_timeout_seconds" {
  type    = number
  default = 300
}

variable "shard_size" {
  type        = number
  default     = 100
  description = "Compartments scanned per worker invocation. Each (region, resource type) is split into jobs of this many compartments, so a bigger number means fewer jobs and fewer function starts. Lower it if workers hit their time limit (worker_detached_timeout_seconds)."
}

variable "findings_retention_days" {
  type        = number
  default     = 365
  description = "Findings, summaries and run snapshots older than this are deleted. 0 disables the lifecycle policy."
}

variable "history_retention_days" {
  type        = number
  default     = 2555
  description = "Retention rule on the history bucket: change records cannot be overwritten or deleted for this many days (about 7 years)."
}

variable "history_lock_time" {
  type        = string
  default     = ""
  description = "RFC 3339 time after which the retention rule is LOCKED, e.g. 2026-12-15T00:00:00Z. Locking is irreversible: nobody, including tenancy admins and Oracle Support, can shorten or delete the rule, and the bucket cannot be deleted until every object has aged out. Must be between 14 and 20 days in the future when you set it (20 is enforced by this stack). Leave empty to keep the rule unlocked while you test."
}

variable "audit_retention_days" {
  type        = number
  default     = 2555
  description = "Retention rule on the admin audit bucket: records of who changed the rules cannot be overwritten or deleted for this many days (about 7 years). Used only when enable_admin is true."
}

variable "audit_lock_time" {
  type        = string
  default     = ""
  description = "RFC 3339 time after which the audit bucket's retention rule is LOCKED, e.g. 2026-12-15T00:00:00Z. Locking is irreversible: nobody, including tenancy admins and Oracle Support, can shorten or delete the rule, and the bucket cannot be deleted until every record has aged out. Must be between 14 and 20 days in the future when you set it (20 is enforced by this stack). Leave empty to keep it unlocked while you test."
}

variable "enable_realtime_events" {
  type        = bool
  default     = true
  description = "Near-real-time change capture: Audit log -> Connector Hub -> event function records changes to users, groups, security lists, network security groups and KMS keys within minutes instead of at the next scan. Requires change tracking, the functions, and var.region to be the tenancy home region (otherwise it is skipped and the scan still covers everything)."
}

variable "enable_event_rules" {
  type        = bool
  default     = false
  description = "Fallback source. false (default): every event trigger is delivered through the Audit log (Connector Hub), whose entries say who made each change, so no Events rule is created. true: also create OCI Events rules for the operations the Events service publishes. Use true only if the Audit-log connector is not available to you; the Events service does not say who made a change, so the user is looked up in the Audit log afterwards and can be missing when the Audit entry has not been written yet."
}

variable "max_event_types_per_rule" {
  type        = number
  default     = 50
  description = "How many event types one OCI Events rule may list. All event types go into a single rule until this is exceeded, then into further rules. 50 is a conservative assumption: confirm the real limit for your tenancy and raise it if you can."
  validation {
    condition     = var.max_event_types_per_rule >= 1
    error_message = "max_event_types_per_rule must be at least 1."
  }
}

variable "extra_event_types" {
  type        = list(string)
  default     = []
  description = "More OCI Events types to watch, for example [\"com.oraclecloud.identitycontrolplane.updatedynamicgroup\"]. They are added to the Events rule. Use with an alert in rules.json that lists the event under audit_events."
}

variable "extra_audit_event_names" {
  type        = list(string)
  default     = []
  description = "More Audit-log event names (data.eventName, for example \"UpdateDynamicGroup\") to pass through the Audit connector. Use with an alert in rules.json that lists the event under audit_events."
}

variable "event_batch_seconds" {
  type        = number
  default     = 60
  description = "Connector Hub flushes a batch to the function at least this often (seconds). Lower means faster capture and more invocations."
}

variable "event_batch_kbs" {
  type        = number
  default     = 1000
  description = "Connector Hub flushes a batch to the function when it reaches this size (KB, 6144 maximum)."
}

variable "enable_connector_log" {
  type        = bool
  default     = false
  description = "Create the connector's run log through Terraform. Off because the Logging service name is unconfirmed; enable the log from the connector's page in the Console instead."
}

variable "event_memory_mb" {
  type    = number
  default = 512
}

variable "create_iam" {
  type        = bool
  default     = true
  description = "Create the dynamic groups and policies. Set false if IAM is managed elsewhere (see iam.tf for the required statements)."
}

variable "subnet_id" {
  type        = string
  default     = ""
  description = "Existing private subnet for the functions. It needs egress to the internet (NAT) to reach other regions' API endpoints. Empty creates a VCN with NAT and service gateways."
}

variable "vcn_cidr" {
  type    = string
  default = "10.250.0.0/24"
}

variable "enable_function_logs" {
  type    = bool
  default = true
}

variable "freeform_tags" {
  type    = map(string)
  default = { "app" = "oci-config-guard" }
}

variable "defined_tags" {
  description = "Defined tags applied to the buckets this stack creates, e.g. {\"Finance.CostCenter\" = \"1234\"}. Set this (and freeform_tags with Owner) so the scanner's own buckets satisfy your tag rules."
  type        = map(string)
  default     = {}
}

# ---- hosted viewer (API Gateway + function) ----
variable "enable_viewer" {
  type        = bool
  default     = false
  description = "Host the history viewer: an API Gateway URL that serves the page and a read-only API backed by the `viewer` function. NO authentication: anyone who can reach the URL can read your findings and change history."
}

variable "viewer_subnet_id" {
  type        = string
  default     = ""
  description = "Existing PUBLIC regional subnet for the gateway. Empty creates a small separate VCN with an internet gateway (the scanner's private VCN is not touched)."
}

variable "viewer_vcn_cidr" {
  type    = string
  default = "10.251.0.0/24"
}

variable "viewer_allowed_cidr" {
  type        = string
  default     = "0.0.0.0/0"
  description = "Source range allowed to reach the gateway on 443 (only used when the stack creates the viewer subnet). Narrow this to your office or VPN range to restrict who can open the viewer."
}

variable "viewer_memory_mb" {
  type        = number
  default     = 2048
  description = "Memory of the viewer function (Functions allows up to 3072 MB). More memory also means more CPU, which speeds up reading many files."
}

variable "viewer_timeout_seconds" {
  type        = number
  default     = 300
  description = "Timeout of the viewer function (Functions allows up to 300 s)."
}

# ---- admin screen (edit rules.json from the viewer, behind an Identity Domain sign-in) ----
variable "enable_admin" {
  type        = bool
  default     = false
  description = "Add the Admin screen: a second deployment on the viewer gateway, at /admin, that runs an OpenID Connect sign-in against your Identity Domain and lets signed-in users edit rules.json. Requires enable_viewer. See docs/ADMIN.md."
}

variable "enable_admin_audit_alerts" {
  type        = bool
  default     = false
  description = "Enable creation of Audit event alerts in Admin. Requires the Admin function to already have Audit read access in the preview compartments and permission to read and update the Config Guard connector."
}

variable "admin_audit_regions" {
  type        = set(string)
  default     = []
  description = "Optional region allowlist for regional connector deployment, Admin Audit previews and new alert delivery. Empty discovers all ready subscribed regions."
}

variable "admin_domain_url" {
  type        = string
  default     = ""
  description = "Identity Domain URL, e.g. https://idcs-abc123.identity.oraclecloud.com (Identity > Domains > your domain > Domain URL; no port, no path)."
}

variable "admin_create_app" {
  type        = bool
  default     = true
  description = "Create the OAuth application in the Identity Domain, store its client secret in Vault and wire the gateway to it. Set to false to use an application you created yourself (then set admin_client_id and admin_client_secret_id)."
}

variable "admin_group_name" {
  type        = string
  default     = ""
  description = "Identity Domain group whose members may sign in to the Admin screen (display name, e.g. guard-admins). Terraform assigns the group to the application and turns on access control, so everyone else is refused at sign-in. Empty = any user in the domain can sign in."
}

variable "admin_default_domain_url" {
  type        = string
  default     = ""
  description = "Default Identity Domain URL for a shared Cloud Compass session. Every user authenticated by this domain can use all tabs, including Admin."
}

variable "admin_domain_wide_access" {
  type        = bool
  default     = false
  description = "Use one OAuth app at admin_domain_url for signed-in domain users. Redirect the public viewer URL to sign-in and allow portal reads. Administrative changes require the stack administrators group."
}

variable "finops_web_bucket" {
  type        = string
  default     = ""
  description = "Private FinOps bucket containing dashboard caches and compartment metadata."
}

variable "finops_web_bucket_compartment_id" {
  type        = string
  default     = ""
  description = "Compartment OCID of the private FinOps bucket."
}

variable "finops_budget_bucket_compartment_id" {
  type        = string
  default     = ""
  description = "Compartment OCID of the cost report bucket containing the budget snapshot."
}

variable "admin_client_id" {
  type        = string
  default     = ""
  description = "Only when admin_create_app = false: client ID of your confidential application (authorization code grant, Introspect operation allowed)."
}

variable "admin_client_secret_id" {
  type        = string
  default     = ""
  description = "Only when admin_create_app = false: OCID of the Vault secret that holds that application's client secret."
}

variable "admin_client_secret_version" {
  type        = number
  default     = 1
  description = "Only when admin_create_app = false: version number of that secret."
}

variable "admin_vault_compartment_id" {
  type        = string
  default     = null
  description = "Resource Manager uses this compartment to list existing vaults and keys. Compass secrets remain in the deployment compartment."
}

variable "admin_vault_id" {
  nullable    = false
  type        = string
  default     = ""
  description = "Optional existing Vault for the client secret. Empty creates a small DEFAULT vault with one software-protected key."
}

variable "admin_key_id" {
  nullable    = false
  type        = string
  default     = ""
  description = "Optional existing key in admin_vault_id to encrypt the secret. Required when admin_vault_id is set."
}

variable "admin_session_hours" {
  type        = number
  default     = 8
  description = "How long a sign-in lasts before users are sent to log in again."
}

variable "log_level" {
  type        = string
  default     = "DEBUG"
  description = "Logging detail for every function. DEBUG logs each step (jobs, resources collected, each rule check, each event) to the function log group, so you can see what happened. Use INFO to cut log volume and cost."
  validation {
    condition     = contains(["DEBUG", "INFO", "WARNING"], var.log_level)
    error_message = "log_level must be DEBUG, INFO or WARNING."
  }
}

variable "orchestrator_detached_timeout_seconds" {
  type        = number
  default     = 3600
  description = "How long the orchestrator may run when started detached (by the schedule or Run now), up to 3600. It starts one worker every dispatch_pace_ms, so 3600 s covers about 7,000 jobs at the default pace. Needs an OCI provider that supports detached_mode_timeout_in_seconds."
  validation {
    condition     = var.orchestrator_detached_timeout_seconds >= 300 && var.orchestrator_detached_timeout_seconds <= 3600
    error_message = "orchestrator_detached_timeout_seconds must be between 300 and 3600."
  }
}

variable "worker_detached_timeout_seconds" {
  type        = number
  default     = 900
  description = "How long one worker may run (it is always started detached), up to 3600. Raise it if large shards time out."
  validation {
    condition     = var.worker_detached_timeout_seconds >= 300 && var.worker_detached_timeout_seconds <= 3600
    error_message = "worker_detached_timeout_seconds must be between 300 and 3600."
  }
}

variable "enable_failure_destination" {
  type        = bool
  default     = true
  description = "Send the orchestrator's failures and timeouts (a run that never finishes) to the notification topic, so a failed scan is never silent. Workers are not included, to avoid one email per failed job; their failures are listed on the Admin screen."
}

variable "full_sweep_hours" {
  type        = number
  default     = 24
  description = "Runs normally scan only the compartments that OCI Search says hold each resource type (plus those that held it last run). Every this many hours a run scans everything, to catch anything Search missed. 0 scans everything every run."
}

variable "enable_custom_checks" {
  type        = bool
  default     = true
  description = "Create the custom-check function and bucket: customers upload Python checks (OCI SDK only), authorize them on the Admin screen, and they run in their own read-only function. See docs/CUSTOM_CHECKS.md."
}

variable "custom_read_policies" {
  type        = list(string)
  default     = ["read keys in tenancy", "read vaults in tenancy"]
  description = "What the custom function may read, as IAM statement bodies (the part after 'Allow dynamic-group <name> to'). Only inspect and read are accepted, so customer code can never change anything in the tenancy. Add the families your checks need, for example 'read instance-family in tenancy'."
  validation {
    condition     = alltrue([for s in var.custom_read_policies : can(regex("^(inspect|read) (buckets|compartments|keys|vaults|vcns|subnets|instances|instance-family|virtual-network-family) in (tenancy|compartment (id )?[A-Za-z0-9._-]+)$", s))])
    error_message = "Every statement must start with inspect or read and end with 'in tenancy' or 'in compartment <name or id>'. Customer code stays read-only; only Terraform can widen what it reads."
  }
}

variable "custom_function_memory_mb" {
  type        = number
  default     = 256
  description = "Memory of the custom-check function. It is called synchronously, so it runs at most 300 seconds per call."
}

variable "custom_retention_days" {
  type        = number
  default     = 14
  description = "Write-once retention of uploaded custom checks. Nobody can overwrite or delete an uploaded file for this many days."
}

variable "custom_lock_time" {
  type        = string
  default     = ""
  description = "RFC 3339 time after which the custom-code bucket's retention rule is LOCKED (irreversible). Must be 14 to 20 days in the future when set (20 is enforced by this stack). Leave empty to keep it unlocked while you test."
}

variable "custom_policy_management" {
  type        = bool
  default     = false
  description = "Allow Admin to maintain custom-check policies in the deployment compartment. Tenancy-wide grants require a separate IAM administrator."
}
