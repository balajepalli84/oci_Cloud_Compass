# All inventory and Limits reads use stack inputs, so an ordinary plan can
# evaluate these output preconditions before an apply creates resources.
locals {
  core_preflight = length(local.relay_catalog) == 0
  app_names = {
    main   = "${local.prefix}-app"
    custom = "${local.prefix}-custom-checks"
  }
  planned_functions = {
    main = concat(
      oci_functions_function.worker[*].display_name, oci_functions_function.orchestrator[*].display_name,
      oci_functions_function.event[*].display_name, oci_functions_function.viewer[*].display_name,
      oci_functions_function.admin[*].display_name, oci_functions_function.bootstrap[*].display_name,
      oci_functions_function.focus[*].display_name, oci_functions_function.finops_cache[*].display_name,
      oci_functions_function.cache_validator[*].display_name, [for f in oci_functions_function.fleet : f.display_name]
    )
    custom = oci_functions_function.custom[*].display_name
  }
  required_apps = toset(concat([local.app_names.main], local.custom_network_count > 0 ? [local.app_names.custom] : []))
}

data "oci_kms_vaults" "preflight" {
  count          = local.core_preflight && local.admin_create_vault ? 1 : 0
  compartment_id = var.compartment_ocid
}
data "oci_functions_applications" "preflight" {
  count          = local.core_preflight ? 1 : 0
  compartment_id = var.compartment_ocid
  state          = "ACTIVE"
}
locals {
  existing_apps = { for app in flatten(data.oci_functions_applications.preflight[*].applications) :
    app.display_name => app.id... if contains(local.required_apps, app.display_name)
  }
}
data "oci_functions_functions" "preflight" {
  for_each       = { for name, ids in local.existing_apps : name => ids[0] if length(ids) == 1 }
  application_id = each.value
  state          = "ACTIVE"
}

locals {
  # Child NoSQL tables use their parent's capacity. Use the actual Terraform
  # resource inputs so optional tables and customer overrides stay in sync.
  capacity_tables = concat(
    values(oci_nosql_table.data), values(oci_nosql_table.v3_top), values(oci_nosql_table.page), values(oci_nosql_table.fleet),
    oci_nosql_table.history_rows[*], oci_nosql_table.focus_charges[*], oci_nosql_table.finops_charges[*]
  )
  table_compartments = local.core_preflight ? toset(concat(
    local.use_nosql ? [var.compartment_ocid] : [],
    var.create_finops_table || (var.enable_focus_ingestion && !local.focus_external) ? [local.finops_data_compartment] : []
  )) : toset([])
}
data "oci_nosql_tables" "preflight" {
  for_each       = setsubtract(local.table_compartments, local.v3 ? [var.compartment_ocid] : [])
  compartment_id = each.key
  state          = "ACTIVE"
}
locals {
  table_inventories = merge(data.oci_nosql_tables.preflight,
    local.core_preflight && local.v3 ? { (var.compartment_ocid) = data.oci_nosql_tables.existing_v3[0] } : {}
  )
  live_table_limits = merge({}, [for compartment, inventory in local.table_inventories : {
    for table in inventory.table_collection : "${compartment}/${lower(table.name)}" => table.table_limits[0]
    if table.state == "ACTIVE" && length(table.table_limits) > 0
  }]...)
  table_demand = [for t in local.capacity_tables : {
    compartment = t.compartment_id
    desired     = t.table_limits[0]
    current     = lookup(local.live_table_limits, "${t.compartment_id}/${lower(t.name)}", null)
  }]
  # Check combined regional demand too when tables span multiple compartments.
  capacity_scopes = setunion(local.table_compartments, length(local.table_compartments) > 1 ? [var.tenancy_ocid] : [])
  nosql_metrics = {
    read-unit-count  = "max_read_units"
    write-unit-count = "max_write_units"
    table-size-gb    = "max_storage_in_gbs"
  }
  nosql_checks = merge({}, [for scope in local.capacity_scopes : {
    for limit, attr in local.nosql_metrics : "${scope}/${limit}" => {
      compartment = scope
      service     = "nosql"
      limit       = limit
      needed = sum(concat([0], [for t in local.table_demand : max(0,
        (attr != "max_storage_in_gbs" && t.desired.capacity_mode == "ON_DEMAND" ? 0 : coalesce(t.desired[attr], 0)) -
        try(t.current.capacity_mode == "ON_DEMAND" && attr != "max_storage_in_gbs" ? 0 : coalesce(t.current[attr], 0), 0)
      ) if t.compartment == scope || scope == var.tenancy_ocid]))
    }
  }]...)
  # Only credit an unambiguous match in the deployment compartment.
  existing_vault = length([for v in flatten(data.oci_kms_vaults.preflight[*].vaults) : v.id
    if v.display_name == "${local.prefix}-admin" && v.vault_type == "DEFAULT" && v.state == "ACTIVE"
  ]) == 1
  core_checks = merge(local.nosql_checks, local.core_preflight ? {
    apps = {
      compartment = var.compartment_ocid, service = "faas", limit = "application-count"
      needed      = length(setsubtract(local.required_apps, keys(data.oci_functions_functions.preflight)))
    }
    functions = {
      compartment = var.compartment_ocid, service = "faas", limit = "function-count"
      needed = sum([for role, names in local.planned_functions : length(setsubtract(toset(names),
      toset(try(data.oci_functions_functions.preflight[local.app_names[role]].functions[*].display_name, []))))])
    }
    } : {}, local.core_preflight && local.admin_create_vault ? {
    vault = {
      compartment = var.compartment_ocid, service = "kms", limit = "virtual-vault-count"
      needed      = local.existing_vault ? 0 : 1
    }
  } : {})
}

data "oci_limits_resource_availability" "core" {
  for_each       = local.core_checks
  compartment_id = each.value.compartment
  service_name   = each.value.service
  limit_name     = each.value.limit
}

locals {
  shortages = [for k, c in local.core_checks :
    "${c.service}/${c.limit} in ${c.compartment}: need ${c.needed} additional, ${data.oci_limits_resource_availability.core[k].available} available"
    if c.needed > 0 && c.needed > data.oci_limits_resource_availability.core[k].available
  ]
}
output "home_capacity_preflight" {
  description = "Additional capacity needed and available at Plan time in the deployment region."
  value = local.core_preflight ? { for k, c in local.core_checks : k => {
    limit = c.limit, additional = c.needed, available = data.oci_limits_resource_availability.core[k].available
  } } : null
  precondition {
    condition     = length(local.shortages) == 0
    error_message = "Compass capacity preflight failed in ${var.region}: ${join("; ", local.shortages)}. Increase the indicated limit, reduce planned capacity, or choose an existing vault and AES key for a vault shortage. Run a fresh Plan."
  }
}
