variable "activate_ingestion" {
  type        = bool
  default     = true
  description = "Enable scheduled scans and the home Audit connector after migration."
}

variable "consolidate_root_iam" {
  type        = bool
  default     = false
  description = "Put FinOps read grants in the single scanner policy at tenancy root."
}

variable "finops_data_compartment_id" {
  type        = string
  default     = ""
  description = "Compartment of the existing FinOps NoSQL data, when outside this deployment."
}

variable "nosql_capacity_overrides" {
  type = map(object({
    gb    = number
    read  = number
    write = number
    mode  = string
  }))
  default = {}
}
