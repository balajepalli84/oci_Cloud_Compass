# A list projection for immutable audit and configuration records. The compatibility
# store remains the source for large payloads and historical reports during migration.
variable "nosql_indexed_history" {
  type        = bool
  default     = false
  description = "Maintain typed indexed history rows in the parallel deployment."
}

variable "nosql_indexed_history_ready" {
  type        = bool
  default     = false
  description = "Serve list pages from indexed history after verified backfill."
}

locals {
  indexed_history    = local.use_nosql && var.nosql_indexed_history
  history_rows_table = local.indexed_history ? oci_nosql_table.history_rows[0].name : ""
  timeline_indexes = {
    stream_time      = ["stream", "reverse_time"]
    resource_time    = ["resource_key", "reverse_time"]
    compartment_time = ["compartment_key", "reverse_time"]
    actor_time       = ["actor_key", "reverse_time"]
    category_time    = ["category", "reverse_time"]
  }
}

resource "oci_nosql_table" "history_rows" {
  count          = local.indexed_history ? 1 : 0
  compartment_id = var.compartment_ocid
  name           = "${replace(local.prefix, "-", "_")}_history_rows"
  ddl_statement  = <<-SQL
    CREATE TABLE ${replace(local.prefix, "-", "_")}_history_rows (
      record_key STRING,
      stream STRING,
      reverse_time LONG,
      event_time STRING,
      resource_key STRING,
      compartment_key STRING,
      actor_key STRING,
      category STRING,
      source_name STRING,
      record JSON,
      PRIMARY KEY (SHARD(record_key))
    )
  SQL
  table_limits {
    capacity_mode      = "PROVISIONED"
    max_read_units     = 800
    max_write_units    = 200
    max_storage_in_gbs = 30
  }
  freeform_tags = var.freeform_tags
  lifecycle {
    prevent_destroy = true
  }
  provisioner "local-exec" {
    command    = "sleep 16"
    on_failure = continue
  }
}

resource "oci_nosql_index" "history_rows" {
  for_each         = local.indexed_history ? local.timeline_indexes : {}
  compartment_id   = var.compartment_ocid
  table_name_or_id = oci_nosql_table.history_rows[0].id
  name             = each.key
  dynamic "keys" {
    for_each = each.value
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
