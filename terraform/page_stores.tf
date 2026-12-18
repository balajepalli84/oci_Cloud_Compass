variable "enable_page_stores" {
  type    = bool
  default = false
}
variable "read_page_stores" {
  type    = bool
  default = false
}
variable "page_table_prefix" {
  type    = string
  default = "compass_page"
}
variable "page_capacity" {
  type    = map(object({ read = number, write = number, gb = number }))
  default = {}
}

locals {
  pages_enabled   = local.v3 && var.enable_page_stores
  page_prefix     = var.page_table_prefix
  page_tables     = jsondecode(file("${path.module}/../function/guard/db/spokes.json"))
  page_doc_prefix = "compass-page-${substr(var.compartment_ocid, -8, 8)}"
  page_env = local.pages_enabled ? {
    COMPASS_PAGE_PREFIX = local.page_prefix
    COMPASS_DOC_PREFIX  = local.page_doc_prefix
    COMPASS_PAGE_READ   = tostring(var.read_page_stores)
  } : {}
  page_indexes = merge([for name, t in local.page_tables : {
    for idx, cols in t.indexes : "${name}/${idx}" => { table = name, name = idx, columns = cols }
  }]...)
}

resource "oci_nosql_table" "page" {
  for_each       = local.pages_enabled ? local.page_tables : {}
  compartment_id = var.compartment_ocid
  name           = "${local.page_prefix}_${each.key}"
  ddl_statement  = replace(each.value.ddl, "{p}", local.page_prefix)
  table_limits {
    capacity_mode      = "PROVISIONED"
    max_read_units     = try(var.page_capacity[each.key].read, each.value.read)
    max_write_units    = try(var.page_capacity[each.key].write, each.value.write)
    max_storage_in_gbs = try(var.page_capacity[each.key].gb, 5)
  }
  lifecycle { prevent_destroy = true }
  provisioner "local-exec" {
    command    = "sleep 16"
    on_failure = continue
  }
}

resource "oci_nosql_index" "page" {
  for_each         = local.pages_enabled ? local.page_indexes : {}
  compartment_id   = var.compartment_ocid
  table_name_or_id = oci_nosql_table.page[each.value.table].id
  name             = each.value.name
  dynamic "keys" {
    for_each = each.value.columns
    content { column_name = keys.value }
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

resource "oci_objectstorage_bucket" "page" {
  for_each       = local.pages_enabled ? toset(["alerts", "reviews", "access-events", "overview"]) : toset([])
  compartment_id = var.compartment_ocid
  namespace      = local.namespace
  name           = "${local.page_doc_prefix}-${each.key}"
  access_type    = "NoPublicAccess"
  versioning     = each.key == "reviews" ? "Enabled" : "Disabled"
  lifecycle { prevent_destroy = true }
}

locals {
  page_roles = {
    worker       = oci_functions_function.worker[*].id
    event        = oci_functions_function.event[*].id
    orchestrator = oci_functions_function.orchestrator[*].id
    viewer       = oci_functions_function.viewer[*].id
    admin        = oci_functions_function.admin[*].id
  }
  page_doc_reads  = { admin = ["overview", "alerts", "access-events", "reviews"], viewer = ["overview"], orchestrator = ["overview"], worker = ["overview", "alerts"], event = ["overview", "alerts"] }
  page_doc_writes = { admin = ["reviews", "overview"], viewer = ["overview"], orchestrator = ["overview"], worker = ["overview", "alerts"], event = ["access-events", "alerts"] }
}

resource "oci_identity_policy" "page_tables" {
  provider       = oci.home
  count          = local.pages_enabled && local.iam_enabled ? 1 : 0
  compartment_id = var.compartment_ocid
  name           = "compass-page-stores"
  description    = "Compass independently provisioned page tables"
  statements = flatten([for role, ids in local.page_roles : [for id in ids :
    "Allow any-user to ${contains(["admin", "viewer"], role) ? "read" : "use"} nosql-rows in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${id}', any {${join(", ", [for t in oci_nosql_table.page : "target.nosql-table.name = '${t.name}'"])}}}"
  ]])
}
resource "oci_identity_policy" "page_documents" {
  provider       = oci.home
  count          = local.pages_enabled && local.iam_enabled ? 1 : 0
  compartment_id = var.compartment_ocid
  name           = "compass-page-documents"
  description    = "Private portal page documents"
  statements = flatten([for role, ids in local.page_roles : [for id in ids : concat([
    "Allow any-user to read objects in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${id}', any {${join(", ", [for n in local.page_doc_reads[role] : "target.bucket.name = '${oci_objectstorage_bucket.page[n].name}'"])}}}"
  ], [for n in local.page_doc_writes[role] : "Allow any-user to manage objects in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${id}', target.bucket.name = '${oci_objectstorage_bucket.page[n].name}', any {request.permission = 'OBJECT_CREATE', request.permission = 'OBJECT_OVERWRITE', request.permission = 'OBJECT_INSPECT'}}"])]])
}

locals {
  overview_snapshot_route = local.admin_enabled && (local.v3_read || var.nosql_current_findings_ready)
  overview_summary_bucket = local.overview_snapshot_route ? (local.pages_enabled ? oci_objectstorage_bucket.page["overview"].name : oci_objectstorage_bucket.overview_summary[0].name) : ""
  finops_snapshot_routes  = local.admin_domain_access && (local.focus_reader || var.finops_web_bucket != "")
  # Object routes bypass the Function's membership check. Retain storage on access changes.
  overview_direct = local.overview_snapshot_route && local.admin_domain_access
  dashboard_objects = merge(local.overview_direct ? {
    "overview" = { bucket = local.overview_summary_bucket, object = "overview/chart-summary.json" }
    } : {}, local.finops_snapshot_routes ? {
    for days in [7, 14, 30] : "finops-${days}" => {
      bucket = local.focus_reader ? oci_objectstorage_bucket.finops_cache[0].name : var.finops_web_bucket
      object = "private/dashboard-cache/v1/${days}.json"
    }
  } : {})
}

resource "oci_objectstorage_bucket" "overview_summary" {
  count          = local.overview_snapshot_route && !local.pages_enabled ? 1 : 0
  compartment_id = var.compartment_ocid
  namespace      = local.namespace
  name           = "${local.prefix}-dashboard-${substr(var.compartment_ocid, -8, 8)}"
  access_type    = "NoPublicAccess"
  freeform_tags  = var.freeform_tags
  defined_tags   = var.defined_tags
}

resource "oci_identity_policy" "overview_summary" {
  count          = local.overview_snapshot_route && !local.pages_enabled && local.iam_enabled ? 1 : 0
  provider       = oci.home
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-overview-summary"
  description    = "Publish the Overview chart summary"
  statements = [for role in ["admin", "worker", "orchestrator"] :
    "Allow any-user to manage objects in ${local.comp_ref} where all {request.principal.type = 'fnfunc', request.principal.id = '${local.page_roles[role][0]}', target.bucket.name = '${local.overview_summary_bucket}', target.object.name = 'overview/chart-summary.json', any {request.permission = 'OBJECT_READ', request.permission = 'OBJECT_INSPECT', request.permission = 'OBJECT_CREATE', request.permission = 'OBJECT_OVERWRITE'}}"
  ]
}

# One read-only credential per fixed object. A subsequent year's stack apply rotates it.
resource "oci_objectstorage_preauthrequest" "dashboard" {
  for_each     = local.dashboard_objects
  namespace    = local.namespace
  bucket       = each.value.bucket
  object       = each.value.object
  access_type  = "ObjectRead"
  name         = "${local.prefix}-dashboard-${each.key}-${formatdate("YYYY", plantimestamp())}"
  time_expires = "${tonumber(formatdate("YYYY", plantimestamp())) + 2}-01-01T00:00:00Z"
  lifecycle { create_before_destroy = true }
}
