locals {
  finops_data_compartment = coalesce(var.finops_data_compartment_id, var.compartment_ocid)
  finops_policy_statements = local.admin_domain_access && local.use_nosql && var.finops_web_bucket != "" && var.create_iam ? [
    "Allow any-user to read nosql-rows in compartment id ${local.finops_data_compartment} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.admin[0].id}', target.nosql-table.name = '${var.finops_table_name}'}",
    "Allow any-user to read objects in compartment id ${var.finops_web_bucket_compartment_id} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.admin[0].id}', target.bucket.name = '${var.finops_web_bucket}', target.object.name = /private*/}",
    "Allow any-user to read objects in compartment id ${var.finops_budget_bucket_compartment_id} where all {request.principal.type = 'fnfunc', request.principal.id = '${oci_functions_function.admin[0].id}', target.bucket.name = 'Cost_Usage_Reports', target.object.name = 'oci_compartment_budgets.csv'}",
  ] : []
}

resource "oci_identity_policy" "admin_finops" {
  provider       = oci.home
  count          = !var.consolidate_root_iam && length(local.finops_policy_statements) > 0 ? 1 : 0
  compartment_id = var.tenancy_ocid
  name           = "${local.prefix}-admin-finops-read"
  description    = "Read access for the signed-in Cloud Compass FinOps tab"
  statements     = local.finops_policy_statements

  lifecycle {
    precondition {
      condition     = var.finops_web_bucket_compartment_id != "" && var.finops_budget_bucket_compartment_id != ""
      error_message = "Set both FinOps source bucket compartment OCIDs."
    }
  }
}
