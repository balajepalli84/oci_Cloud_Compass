locals {
  use_nosql             = var.data_backend == "nosql"
  nosql_resource_tables = ["findings", "history", "activity"]
  base_nosql_tables = {
    # Scan and Audit jobs write to these stores. Match the live Compass allocation.
    findings = { gb = 15, read = 3000, write = 450, mode = "PROVISIONED" }
    history  = { gb = 15, read = 600, write = 160, mode = "PROVISIONED" }
    activity = { gb = 15, read = 600, write = 160, mode = "PROVISIONED" }
    config   = { gb = 1, read = 200, write = 10, mode = "PROVISIONED" }
    audit    = { gb = 1, read = 100, write = 10, mode = "PROVISIONED" }
  }
  nosql_tables = { for name, table in local.base_nosql_tables : name => try(var.nosql_capacity_overrides[name], table) }
  data_names = local.use_nosql ? { for key, table in oci_nosql_table.data : key => table.name } : {
    config   = oci_objectstorage_bucket.config[0].name
    findings = oci_objectstorage_bucket.findings[0].name
    history  = oci_objectstorage_bucket.history[0].name
    audit    = try(oci_objectstorage_bucket.audit[0].name, "")
    activity = ""
  }
}

variable "nosql_replica_regions" {
  type        = set(string)
  default     = []
  description = "Secondary regions for Global Active findings, change history, and Activity tables. Freeze their schemas before adding replicas."
}

variable "nosql_regional_writes" {
  type        = bool
  default     = false
  description = "Write observations in their source region after all NoSQL replicas are initialized."
}

variable "nosql_keep_frozen_schema" {
  type        = bool
  default     = false
  description = "Keep existing data table schemas frozen after removing the last NoSQL replica."
}

variable "nosql_findings_index_ready" {
  type        = bool
  default     = false
  description = "Use the date index for long findings windows after the historical backfill and writer rollout."
}

variable "nosql_current_findings_ready" {
  type        = bool
  default     = false
  description = "Serve premerged findings after backfilling the retained scan observations."
}

# Run the saved plan with parallelism 1 in Resource Manager. A pause after
# each create and before each index drop spaces DDL across resource types.
# A shell failure must not taint a durable table or force its replacement.
resource "oci_nosql_table_replica" "data" {
  for_each = local.use_nosql ? {
    for pair in setproduct(toset(local.nosql_resource_tables), setsubtract(var.nosql_replica_regions, toset([var.region]))) :
    "${pair[0]}/${pair[1]}" => { table = pair[0], region = pair[1] }
  } : {}
  compartment_id   = var.compartment_ocid
  table_name_or_id = oci_nosql_table.data[each.value.table].id
  region           = each.value.region
  depends_on       = [oci_nosql_index.date, oci_nosql_index.resource_date]
  lifecycle {
    prevent_destroy = true
  }
  provisioner "local-exec" {
    command    = "sleep 16"
    on_failure = continue
  }
}

resource "oci_nosql_table" "data" {
  for_each       = local.use_nosql ? local.nosql_tables : {}
  compartment_id = var.compartment_ocid
  name           = "${replace(local.prefix, "-", "_")}_${each.key}"
  # Keep the exact canonical DDL returned by OCI for frozen tables to avoid a schema update on refresh.
  ddl_statement = (var.nosql_keep_frozen_schema || length(var.nosql_replica_regions) > 0) && contains(local.nosql_resource_tables, each.key) ? "CREATE TABLE ${replace(local.prefix, "-", "_")}_${each.key}(docid STRING, segment INTEGER, kind STRING, name STRING, rootkey STRING, slicekey STRING, stamp STRING, versionid STRING, bytecount LONG, blobid STRING, parts INTEGER, content STRING, eventday STRING, resourcekeys ARRAY(STRING), PRIMARY KEY(SHARD(docid), segment)) WITH SCHEMA FROZEN FORCE" : <<-SQL
    CREATE TABLE ${replace(local.prefix, "-", "_")}_${each.key} (
      docid STRING, segment INTEGER, kind STRING, name STRING, rootkey STRING, slicekey STRING,
      stamp STRING, versionid STRING, bytecount LONG, blobid STRING, parts INTEGER, content STRING${contains(local.nosql_resource_tables, each.key) ? ",\n      eventday STRING, resourcekeys ARRAY(STRING)" : ""},
      PRIMARY KEY (SHARD(docid), segment)
    )
  SQL
  table_limits {
    capacity_mode      = each.value.mode
    max_storage_in_gbs = each.value.gb
    max_read_units     = each.value.read
    max_write_units    = each.value.write
  }
  freeform_tags = var.freeform_tags
  defined_tags  = length(var.defined_tags) > 0 ? var.defined_tags : null
  lifecycle {
    prevent_destroy = true
  }
  provisioner "local-exec" {
    command    = "sleep 16"
    on_failure = continue
  }
}

resource "oci_nosql_index" "resource_date" {
  for_each         = { for key, table in oci_nosql_table.data : key => table if contains(local.nosql_resource_tables, key) }
  compartment_id   = var.compartment_ocid
  table_name_or_id = each.value.id
  name             = "resource_date"
  dynamic "keys" {
    for_each = ["resourcekeys[]", "eventday"]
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

resource "oci_nosql_index" "date" {
  for_each         = { for key, table in oci_nosql_table.data : key => table if contains(local.nosql_resource_tables, key) }
  compartment_id   = var.compartment_ocid
  table_name_or_id = each.value.id
  name             = "document_date"
  keys {
    column_name = "eventday"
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

resource "oci_nosql_index" "catalog" {
  for_each         = oci_nosql_table.data
  compartment_id   = var.compartment_ocid
  table_name_or_id = each.value.id
  name             = "document_catalog"
  dynamic "keys" {
    for_each = ["kind", "rootkey", "slicekey"]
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

resource "oci_nosql_index" "current_findings" {
  count            = local.use_nosql ? 1 : 0
  compartment_id   = var.compartment_ocid
  table_name_or_id = oci_nosql_table.data["findings"].id
  name             = "finding_day"
  keys {
    column_name = "kind"
  }
  keys {
    column_name = "eventday"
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
