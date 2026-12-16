# Cloud Compass v3 typed tables (docs/DESIGN_V3.md). Table and index definitions come from
# function/guard/db/schema.json, the same file the data layer and its tests use.
# Child tables take no table_limits: they share the capacity of their top-level table.

variable "enable_v3_tables" {
  type        = bool
  default     = false
  description = "Create the Cloud Compass v3 typed NoSQL tables."
}

variable "v3_table_prefix" {
  type        = string
  default     = "compass_v3"
  description = "Name prefix of the v3 tables (compass_v3_tenant, compass_v3_resource, ...)."
  validation {
    condition     = can(regex("^[A-Za-z][A-Za-z0-9_]{0,40}$", var.v3_table_prefix))
    error_message = "v3_table_prefix must be letters, digits and underscores, starting with a letter."
  }
}

variable "v3_capacity" {
  type = map(object({
    gb    = number
    read  = number
    write = number
    mode  = string
  }))
  default = {
    tenant   = { gb = 1, read = 100, write = 20, mode = "PROVISIONED" }
    resource = { gb = 50, read = 1500, write = 400, mode = "PROVISIONED" }
    rollup   = { gb = 1, read = 100, write = 20, mode = "PROVISIONED" }
  }
  description = "Capacity of the v3 top-level tables."
}

# Preserve earlier installations at the same Terraform resource addresses.
# This read uses the deployment region and the selected compartment at Plan time.
data "oci_nosql_tables" "existing_v3" {
  count          = local.v3 ? 1 : 0
  compartment_id = var.compartment_ocid
}

locals {
  v3                   = local.use_nosql && var.enable_v3_tables
  v3_prefix            = var.v3_table_prefix
  v3_schema            = jsondecode(file("${path.module}/../function/guard/db/schema.json"))
  compatibility_tables = toset(["rollup", "tenant.run", "tenant.admin_log"])
  existing_table_names = toset(flatten([for result in data.oci_nosql_tables.existing_v3 : [
    for table in result.table_collection : lower(table.name)
  ]]))
  v3_tables = {
    for t in local.v3_schema.tables : t.name => replace(t.ddl, "{p}", local.v3_prefix)
    if !contains(local.compatibility_tables, t.name) || contains(local.existing_table_names, lower("${local.v3_prefix}_${t.name}"))
  }
  # Depth = number of dots in the table name: parents must exist before their children.
  v3_level = { for depth in [0, 1, 2] : depth => { for name, ddl in local.v3_tables : name => ddl if length(split(".", name)) == depth + 1 } }
  v3_indexes = merge([for table, indexes in local.v3_schema.indexes : {
    for name, columns in indexes : "${table}/${name}" => { table = table, name = name, columns = columns }
  } if contains(keys(local.v3_tables), table)]...)
}

resource "oci_nosql_table" "v3_top" {
  for_each       = local.v3 ? local.v3_level[0] : {}
  compartment_id = var.compartment_ocid
  name           = "${local.v3_prefix}_${each.key}"
  ddl_statement  = each.value
  table_limits {
    capacity_mode      = var.v3_capacity[each.key].mode
    max_storage_in_gbs = var.v3_capacity[each.key].gb
    max_read_units     = var.v3_capacity[each.key].read
    max_write_units    = var.v3_capacity[each.key].write
  }
  freeform_tags = var.freeform_tags
  defined_tags  = length(var.defined_tags) > 0 ? var.defined_tags : null
  lifecycle {
    prevent_destroy = true
    precondition {
      condition     = !local.v3_read || length(local.v3_cursor_signing_key) >= 32
      error_message = "Set v3_cursor_key to a shared random secret before enabling v3 reads."
    }
  }
  provisioner "local-exec" {
    command    = "sleep 16"
    on_failure = continue
  }
}

resource "oci_nosql_table" "v3_child" {
  for_each       = local.v3 ? local.v3_level[1] : {}
  compartment_id = var.compartment_ocid
  name           = "${local.v3_prefix}_${each.key}"
  ddl_statement  = each.value
  freeform_tags  = var.freeform_tags
  defined_tags   = length(var.defined_tags) > 0 ? var.defined_tags : null
  depends_on     = [oci_nosql_table.v3_top]
  lifecycle {
    prevent_destroy = true
  }
  provisioner "local-exec" {
    command    = "sleep 16"
    on_failure = continue
  }
}

resource "oci_nosql_table" "v3_grandchild" {
  for_each       = local.v3 ? local.v3_level[2] : {}
  compartment_id = var.compartment_ocid
  name           = "${local.v3_prefix}_${each.key}"
  ddl_statement  = each.value
  freeform_tags  = var.freeform_tags
  defined_tags   = length(var.defined_tags) > 0 ? var.defined_tags : null
  depends_on     = [oci_nosql_table.v3_child]
  lifecycle {
    prevent_destroy = true
  }
  provisioner "local-exec" {
    command    = "sleep 16"
    on_failure = continue
  }
}

resource "oci_nosql_index" "v3" {
  for_each         = local.v3 ? local.v3_indexes : {}
  compartment_id   = var.compartment_ocid
  table_name_or_id = merge(oci_nosql_table.v3_top, oci_nosql_table.v3_child, oci_nosql_table.v3_grandchild)[each.value.table].id
  name             = each.value.name
  dynamic "keys" {
    for_each = each.value.columns
    content {
      column_name = keys.value
    }
  }
  provisioner "local-exec" {
    command    = "sleep 16"
    on_failure = continue
  }
  provisioner "local-exec" {
    when       = destroy
    command    = "sleep 16"
    on_failure = continue
  }
}

output "v3_tables" {
  value = local.v3 ? { for name, t in merge(oci_nosql_table.v3_top, oci_nosql_table.v3_child, oci_nosql_table.v3_grandchild) : name => t.name } : null
}

# ---------------------------------------------------------------- phase 3: scanner dual write
variable "v3_dual_write" {
  type        = bool
  default     = false
  description = "Workers and the event function also write the v3 tables (legacy storage stays the source of truth)."
}

variable "v3_tenant" {
  type        = string
  default     = "t0000001"
  description = "Tenant id of this deployment in the v3 tables (t + 7 lowercase letters or digits)."
  validation {
    condition     = can(regex("^t[0-9a-z]{7}$", var.v3_tenant))
    error_message = "v3_tenant must be t followed by 7 lowercase letters or digits."
  }
}

variable "v3_read" {
  type        = bool
  default     = false
  description = "The viewer, Admin and orchestrator read findings, changes and Activity from the v3 tables."
}

variable "v3_cursor_key" {
  type        = string
  sensitive   = true
  default     = ""
  description = "Shared random cursor signing secret for v3 readers (at least 32 characters)."
}

locals {
  v3_write       = local.v3 && var.v3_dual_write && local.functions_enabled
  v3_read        = local.v3 && var.v3_read && local.functions_enabled
  v3_connection  = merge(local.page_env, { V3_TABLE_PREFIX = local.v3_prefix, V3_TENANT = var.v3_tenant, V3_REGION = var.region, V3_EVIDENCE_BUCKET = "${local.prefix}-evidence" })
  v3_env         = local.v3_write ? local.v3_connection : {} # worker, event
  v3_read_env    = local.v3_read ? merge(local.v3_connection, { V3_READ = "true", COMPASS_CURSOR_SECRET_ID = local.cursor_secret_id }) : {}
  v3_table_names = [for name, ddl in local.v3_tables : "${local.v3_prefix}_${name}"]
  v3_table_match = join(", ", [for t in local.v3_table_names : "target.nosql-table.name = '${t}'"])
}

# Kept in the Compass compartment, scoped to the v3 tables. The scanner dynamic group holds the orchestrator,
# worker, event and viewer functions; the Admin function is named by its own OCID.
resource "oci_identity_policy" "v3_tables" {
  provider       = oci.home
  count          = local.iam_enabled && (local.v3_write || local.v3_read) ? 1 : 0
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-v3-tables"
  description    = "Cloud Compass functions read (and, with dual write, write) the v3 tables"
  statements = concat(
    [for id in concat(oci_functions_function.worker[*].id, oci_functions_function.event[*].id, oci_functions_function.orchestrator[*].id) :
      "Allow any-user to manage objects in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${id}', target.bucket.name = '${local.prefix}-evidence', any {request.permission = 'OBJECT_CREATE', request.permission = 'OBJECT_INSPECT'}}"
    ],
    [for id in oci_functions_function.admin[*].id :
      "Allow any-user to read objects in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${id}', target.bucket.name = '${local.prefix}-evidence'}"
    ],
    ["Allow any-user to ${local.v3_write ? "use" : "read"} nosql-rows in ${local.comp_ref} where all {${local.project_function_principals}, any {${local.v3_table_match}}}"],
    local.v3_read && local.admin_enabled ? [
      "Allow any-user to read nosql-rows in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.admin[0].id}', any {${local.v3_table_match}}}",
    ] : [],
  )
}

resource "oci_objectstorage_bucket" "v3_evidence" {
  count          = local.v3 ? 1 : 0
  compartment_id = var.compartment_ocid
  namespace      = local.namespace
  name           = "${local.prefix}-evidence"
  access_type    = "NoPublicAccess"
  lifecycle {
    prevent_destroy = true
  }
}

# Resource Manager supplies a generated key through its stack override when no key is entered.
locals {
  v3_cursor_signing_key = var.v3_cursor_key
}
