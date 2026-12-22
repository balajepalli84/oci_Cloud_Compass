# Resource-principal inventory grants exclude object payloads and secret bundles.
# Project writes and notifications are granted separately. Use create_iam = false to supply policies externally.

locals {
  iam_enabled = var.create_iam && local.functions_enabled
  comp_ref    = "compartment id ${var.compartment_ocid}"

  scanner_statements = concat([
    "Allow any-user to use ons-topics in ${local.comp_ref} where all {request.permission = 'ONS_TOPIC_PUBLISH', ${local.scanner_principals}}",
    ], local.functions_enabled ? [for target in [oci_functions_function.orchestrator[0].id, oci_functions_function.worker[0].id] :
    "Allow any-user to use fn-invocation in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.orchestrator[0].id}', target.function.id = '${target}'}"
    ] : [], local.functions_enabled && var.enable_custom_checks ? [
    "Allow any-user to use fn-invocation in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.worker[0].id}', target.function.id = '${oci_functions_function.custom[0].id}'}"
  ] : [])

  # WORM history bucket. The same statement shape as the findings bucket above, because a narrower one
  # (OBJECT_CREATE/READ/INSPECT only, via request.permission) was denied with BucketNotFound in practice.
  # Immutability does not rest on IAM: the code only ever writes new keys (If-None-Match) and the bucket's
  # retention rule blocks overwrite and delete for history_retention_days.
  scanner_read_function_ids = local.functions_enabled ? concat(
    [oci_functions_function.orchestrator[0].id, oci_functions_function.worker[0].id],
  local.realtime_enabled ? [oci_functions_function.event[0].id] : []) : []
  scanner_function_ids = concat(local.scanner_read_function_ids,
  local.viewer_enabled ? [oci_functions_function.viewer[0].id] : [])
  project_function_principals = "request.principal.type = 'fnfunc', any {${join(", ", [for id in local.scanner_function_ids : "request.principal.id = '${id}'"])}}"

  history_statements = local.use_nosql ? concat(
    [for key in ["config", "findings", "history", "activity"] : "Allow any-user to read nosql-rows in ${local.comp_ref} where all {${local.project_function_principals}, target.nosql-table.name = '${local.data_names[key]}'}"],
    [for key in ["findings", "history", "activity"] : "Allow any-user to use nosql-rows in ${local.comp_ref} where all {${local.scanner_principals}, target.nosql-table.name = '${local.data_names[key]}'}"]
    ) : [
    "Allow any-user to read objects in ${local.comp_ref} where all {${local.project_function_principals}, target.bucket.name = '${local.data_names.config}'}",
    "Allow any-user to read objects in ${local.comp_ref} where all {${local.project_function_principals}, target.bucket.name = '${local.data_names.findings}'}",
    "Allow any-user to manage objects in ${local.comp_ref} where all {${local.scanner_principals}, target.bucket.name = '${local.data_names.findings}'}",
    "Allow any-user to read objects in ${local.comp_ref} where all {${local.project_function_principals}, target.bucket.name = '${local.data_names.history}'}",
    "Allow any-user to manage objects in ${local.comp_ref} where all {${local.scanner_principals}, target.bucket.name = '${local.data_names.history}'}",
  ]
}

locals {
  scanner_policy_statements = concat(local.scanner_statements, local.history_statements, local.indexed_history ? [
    "Allow any-user to read nosql-rows in ${local.comp_ref} where all {${local.project_function_principals}, target.nosql-table.name = '${local.history_rows_table}'}",
    "Allow any-user to use nosql-rows in ${local.comp_ref} where all {${local.scanner_principals}, target.nosql-table.name = '${local.history_rows_table}'}",
    ] : [], var.activate_ingestion ? [
    "Allow any-user to manage functions-family in ${local.comp_ref} where all {request.principal.type = 'resourceschedule', request.principal.id = '${oci_resource_scheduler_schedule.scan[0].id}'}",
  ] : [])
  scanner_principals      = "request.principal.type = 'fnfunc', any {${join(", ", [for id in local.scanner_read_function_ids : "request.principal.id = '${id}'"])}}"
  tenancy_read_principals = "request.principal.type = 'fnfunc', any {${join(", ", [for id in local.scanner_read_function_ids : "request.principal.id = '${id}'"])}}"
}

# Keep the Admin principal out of scanner write and NSG rule grants. Its
# dependency map and path checks require only scoped read operations.
locals {
  dependency_list_operations = [
    "ListVcns", "ListSubnets", "ListSecurityLists", "ListRouteTables", "ListNetworkSecurityGroups",
    "ListInstances", "ListVolumes", "ListLoadBalancers", "ListVolumeAttachments", "ListVnicAttachments",
    "ListBootVolumes", "ListBootVolumeAttachments",
    "ListNetworkSecurityGroupSecurityRules", "ListNetworkSecurityGroupVnics",
    "GetVnic"
  ]
  dependency_requests  = join(", ", [for op in local.dependency_list_operations : "request.operation = '${op}'"])
  inventory_principals = local.admin_enabled ? "any {all {${local.tenancy_read_principals}}, all {request.principal.type = 'fnfunc', request.principal.id = '${local.admin_function_id}', any {${local.dependency_requests}, request.permission = 'VNPA_READ', request.permission = 'VNPA_INSPECT'}}}" : local.tenancy_read_principals
}

resource "oci_identity_policy" "scanner" {
  provider       = oci.home
  count          = local.iam_enabled ? 1 : 0
  compartment_id = var.tenancy_ocid
  name           = "${local.prefix}-scanner"
  description    = "Tenancy-wide OCI Config Guard grants for scanning, Audit collection and configured checks"
  statements = concat([
    "Allow any-user to read all-resources in tenancy where all {${local.inventory_principals}, request.permission != 'SECRET_BUNDLE_READ', request.permission != 'OBJECT_READ'}",
    # Listing NSG rules requires the use verb. Grant only the list operation.
    "Allow any-user to use network-security-groups in tenancy where all {${local.tenancy_read_principals}, request.permission = 'NETWORK_SECURITY_GROUP_LIST_SECURITY_RULES'}",
    ],
    local.realtime_enabled ? [local.connector_audit_read_statement] : [],
    local.admin_enabled && var.enable_custom_checks ? [local.admin_compartment_read_statement] : [],

    local.admin_enabled && local.audit_connector_enabled && var.enable_admin_audit_alerts ? concat(
      var.enable_custom_checks ? [] : [local.admin_audit_compartment_read_statement],
      [local.admin_audit_read_statement],
    ) : [],
    local.custom_iam_enabled ? [for s in local.custom_policy_statements : s if length(split(" in ${local.comp_ref}", s)) == 1] : [],
    var.consolidate_root_iam ? local.finops_policy_statements : [],
  )
}

resource "oci_identity_policy" "scanner_project" {
  provider       = oci.home
  count          = local.iam_enabled ? 1 : 0
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-scanner-project"
  description    = "Read-only compliance scanning plus the framework's own buckets, topic and worker invocation"
  statements     = [for statement in local.scanner_policy_statements : statement if length(split(" in ${local.comp_ref}", statement)) > 1]
}

resource "oci_identity_policy" "audit_nosql" {
  provider       = oci.home
  count          = local.iam_enabled && local.use_nosql && local.audit_connector_enabled ? 1 : 0
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-audit-nosql-project"
  description    = "Grants the Audit handler access to its NoSQL rows by function OCID for regional delivery"
  statements = concat(
    ["Allow any-user to read nosql-rows in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.event[0].id}', target.nosql-table.name = '${local.data_names.config}'}"],
    [for key in ["findings", "history", "activity"] : "Allow any-user to use nosql-rows in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.event[0].id}', target.nosql-table.name = '${local.data_names[key]}'}"],
  )
}

resource "oci_identity_policy" "nosql_audit_bucket" {
  provider       = oci.home
  count          = local.use_nosql && local.iam_enabled ? 1 : 0
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-table-audit-project"
  description    = "Allows only Config Guard write functions to archive NoSQL operations in their WORM bucket"
  statements = [for id in concat(
    [oci_functions_function.orchestrator[0].id, oci_functions_function.worker[0].id],
    local.realtime_enabled ? [oci_functions_function.event[0].id] : [],
    local.admin_enabled ? [oci_functions_function.admin[0].id] : []
  ) : "Allow any-user to manage objects in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${id}', target.bucket.name = '${oci_objectstorage_bucket.table_audit[0].name}'}"]
}

# Created in the first apply (not gated on the functions) so it exists before the functions are created:
# the Functions service reads the code archive with the application's resource principal.
resource "oci_identity_policy" "code_read" {
  provider       = oci.home
  count          = var.create_iam ? 1 : 0
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-code-read-project"
  description    = "Lets the functions application read its code archive from the code bucket"
  statements = [for id in concat([oci_functions_application.app.id], oci_functions_application.custom[*].id) :
    "Allow any-user to read objects in ${local.comp_ref} where all {request.principal.type = 'fnapp', request.principal.id = '${id}', target.bucket.name = '${oci_objectstorage_bucket.code.name}'}"
  ]
}

# Service principals: the Functions service attaching VNICs, Object Storage running the lifecycle policy.
resource "oci_identity_policy" "faas_service" {
  provider       = oci.home
  count          = local.iam_enabled ? 1 : 0
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-faas-service-project"
  description    = "Lets the Functions service use the VCN"
  statements     = ["Allow service FaaS to use virtual-network-family in ${local.comp_ref}"]
}

resource "oci_identity_policy" "objectstorage_lifecycle" {
  provider       = oci.home
  count          = var.create_iam && var.findings_retention_days > 0 && !local.use_nosql ? 1 : 0
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-os-lifecycle-project"
  description    = "Lets Object Storage run the findings retention lifecycle policy"
  statements     = ["Allow service objectstorage-${var.region} to manage object-family in ${local.comp_ref}"]
}

# Connector Hub acts as its own principal (request.principal.type = 'serviceconnector'). It reads the tenancy
# Audit log and invokes the event function. The log statement is scoped to connectors in this compartment
# rather than to one log group, because the Audit group is a reserved name that policies cannot reliably target.
locals {
  connector_audit_read_statement = "Allow any-user to read log-content in tenancy where all {request.principal.type = 'serviceconnector', request.principal.compartment.id = '${var.compartment_ocid}'}"
  connector_policy_statements = local.realtime_enabled ? concat([
    "Allow any-user to use fn-function in ${local.comp_ref} where all {request.principal.type = 'serviceconnector', request.principal.compartment.id = '${var.compartment_ocid}', target.function.id = '${oci_functions_function.event[0].id}'}",
    "Allow any-user to use fn-invocation in ${local.comp_ref} where all {request.principal.type = 'serviceconnector', request.principal.compartment.id = '${var.compartment_ocid}', target.function.id = '${oci_functions_function.event[0].id}'}",
    ],
    local.audit_connector_enabled ? [for family in ["fn-function", "fn-invocation"] :
      "Allow any-user to use ${family} in ${local.comp_ref} where all {request.principal.type = 'cloudevents-rule', request.principal.compartment.id = '${var.compartment_ocid}', target.function.id = '${oci_functions_function.event[0].id}'}"
    ] : [],
    # The Events rules live in the root compartment and call the event function as their own principal.
    length(local.event_rules) > 0 ? [
      "Allow any-user to use fn-function in ${local.comp_ref} where all {request.principal.type = 'cloudevents-rule', request.principal.compartment.id = '${var.tenancy_ocid}', target.function.id = '${oci_functions_function.event[0].id}'}",
      "Allow any-user to use fn-invocation in ${local.comp_ref} where all {request.principal.type = 'cloudevents-rule', request.principal.compartment.id = '${var.tenancy_ocid}', target.function.id = '${oci_functions_function.event[0].id}'}",
  ] : []) : []
}

resource "oci_identity_policy" "connector_project" {
  provider       = oci.home
  count          = local.iam_enabled && local.realtime_enabled ? 1 : 0
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-connector-project"
  description    = "Lets the audit connector read the Audit log and invoke the event function"
  statements     = [for statement in local.connector_policy_statements : statement if length(split(" in ${local.comp_ref}", statement)) > 1]
}

# API Gateway invokes the viewer function with its own principal.
resource "oci_identity_policy" "apigw_invoke" {
  provider       = oci.home
  count          = local.viewer_enabled && var.create_iam ? 1 : 0
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-apigw-invoke-project"
  description    = "Lets API Gateways in the stack compartment invoke functions in it (history viewer)"
  statements = [for id in concat(oci_functions_function.viewer[*].id, oci_functions_function.admin[*].id) :
    "Allow any-user to use fn-invocation in ${local.comp_ref} where all {request.principal.type = 'ApiGateway', request.principal.id = '${oci_apigateway_gateway.viewer[0].id}', target.function.id = '${id}'}"
  ]
}

# The admin function is the only identity that can WRITE the rules file. The policy matches that one function's
# resource principal by its OCID, so it needs no dynamic group (tenancies cap those) and stays separate from the
# scanner group, which can only read the config bucket.
locals {
  admin_function_id                = local.admin_enabled ? oci_functions_function.admin[0].id : ""
  admin_compartment_read_statement = "Allow any-user to inspect compartments in tenancy where request.principal.id = '${local.admin_function_id}'"
  admin_policy_statements = local.admin_enabled ? concat(var.enable_custom_checks && var.custom_policy_management ? [
    "Allow any-user to manage policies in ${local.comp_ref} where all {request.principal.id = '${oci_functions_function.admin[0].id}', target.policy.name = /cfgguard-custom-*/}"
    ] : [], [
    "Allow any-user to read objectstorage-namespaces in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.admin[0].id}'}",
    # "Scan this rule now" starts the orchestrator, and only the orchestrator, with the rule id. It can read nothing extra.
    "Allow any-user to use fn-function in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.admin[0].id}', target.function.id = '${oci_functions_function.orchestrator[0].id}'}",
    "Allow any-user to use fn-invocation in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.admin[0].id}', target.function.id = '${oci_functions_function.orchestrator[0].id}'}",
    # The Admin Functions list reads this application's functions at runtime (guard/deployment.py).
    "Allow any-user to read fn-function in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.admin[0].id}'}",
    # Read-only view of the findings bucket: the Status panels show the last run, the last event batch and per-rule results.
    ],
    # Read-only view of the custom-code bucket, so the Custom functions panel can list the uploaded files and hash them.
    # The custom-code bucket: the Admin screen uploads new versions (the retention rule makes them write-once) and lists them.
    var.enable_custom_checks ? [
      "Allow any-user to manage objects in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.admin[0].id}', target.bucket.name = '${oci_objectstorage_bucket.custom[0].name}'}",
    ] : [],
    local.use_nosql ? concat(
      [for name in concat(values(local.data_names), local.indexed_history ? [local.history_rows_table] : []) : "Allow any-user to read nosql-rows in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.admin[0].id}', target.nosql-table.name = '${name}'}"],
      [for key in ["config", "audit"] : "Allow any-user to use nosql-rows in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.admin[0].id}', target.nosql-table.name = '${local.data_names[key]}'}"]
      ) : [
      "Allow any-user to manage objects in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.admin[0].id}', target.bucket.name = '${local.data_names.config}'}",
      "Allow any-user to read objects in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.admin[0].id}', target.bucket.name = '${local.data_names.findings}'}",
      "Allow any-user to manage objects in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.admin[0].id}', target.bucket.name = '${local.data_names.audit}'}",
  ]) : []
}

resource "oci_identity_policy" "admin_project" {
  provider       = oci.home
  count          = local.admin_enabled && var.create_iam ? 1 : 0
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-admin-project"
  description    = "Lets the admin function edit the rules file and log who changed it"
  statements     = [for statement in local.admin_policy_statements : statement if length(split(" in ${local.comp_ref}", statement)) > 1]
}

locals {
  admin_audit_compartment_read_statement = "Allow any-user to inspect compartments in tenancy where all {request.principal.type = 'fnfunc', request.principal.id = '${local.admin_function_id}', request.operation = 'ListCompartments'}"
  admin_audit_read_statement             = "Allow any-user to read audit-events in tenancy where all {request.principal.type = 'fnfunc', request.principal.id = '${local.admin_function_id}'}"
  admin_audit_alerts_policy_statements = local.admin_enabled && local.audit_connector_enabled ? [
    "Allow any-user to use serviceconnectors in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.admin[0].id}', target.serviceconnector.id = '${oci_sch_service_connector.audit_events[0].id}', any {request.operation = 'GetServiceConnector', request.operation = 'UpdateServiceConnector'}}",
  ] : []
}

resource "oci_identity_policy" "admin_audit_alerts_project" {
  provider       = oci.home
  count          = local.admin_enabled && local.audit_connector_enabled && var.enable_admin_audit_alerts && var.create_iam ? 1 : 0
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-admin-audit-alerts-project"
  description    = "Lets Config Guard Admin preview Audit events and update its existing connector"

  statements = [for statement in local.admin_audit_alerts_policy_statements : statement if length(split(" in ${local.comp_ref}", statement)) > 1]
}

# Lets the orchestrator's failure destination publish to the notification topic. The principal form is the one Oracle's
# destination policy examples use; if failure notifications do not arrive, check this statement first.
resource "oci_identity_policy" "fn_destination" {
  provider       = oci.home
  count          = local.iam_enabled && var.enable_failure_destination ? 1 : 0
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-fn-destination-project"
  description    = "Lets OCI Config Guard functions send failure notifications to the topic"
  statements = [
    "Allow any-user to use ons-topics in ${local.comp_ref} where all {request.permission = 'ONS_TOPIC_PUBLISH', request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.orchestrator[0].id}'}",
  ]
}

# ---- custom checks: customer code gets its own identity, read-only ------------------------------------------------
# No dynamic group is created (tenancies have a quota on them). The policy names exactly this one function with
# request.principal.id, so it applies to nothing else. Only inspect/read statements (enforced by the custom_read_policies
# validation) plus read of its own code bucket. Nothing here can write.
locals {
  custom_iam_enabled = local.iam_enabled && var.enable_custom_checks
  custom_who         = local.custom_iam_enabled ? "request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.custom[0].id}'" : ""
}

locals {
  custom_policy_statements = concat(
    ["Allow any-user to read objects in ${local.comp_ref} where all {${local.custom_who}, target.bucket.name = '${oci_objectstorage_bucket.custom[0].name}'}"],
    local.use_nosql ? ["Allow any-user to read nosql-rows in ${local.comp_ref} where all {${local.custom_who}, target.nosql-table.name = '${local.data_names.config}'}"] : [
      "Allow any-user to read objects in ${local.comp_ref} where all {${local.custom_who}, target.bucket.name = '${local.data_names.config}', target.object.name = 'rules.json'}"
    ],
    [for s in var.custom_read_policies : "Allow any-user to ${s} where all {${local.custom_who}}"],
  )
}

resource "oci_identity_policy" "custom_project" {
  provider       = oci.home
  count          = local.custom_iam_enabled ? 1 : 0
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-custom-project"
  description    = "Read-only access for customer code in the custom-check function"
  statements     = [for statement in local.custom_policy_statements : statement if length(split(" in ${local.comp_ref}", statement)) > 1]
}
