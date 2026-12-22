output "regional_audit_deploy_url" {
  description = "Deploy all READY non-home regions sequentially with this core release."
  value = length(oci_objectstorage_bucket.relay_registry) > 0 ? "https://cloud.oracle.com/resourcemanager/stacks/create?region=${var.region}&zipUrl=https://github.com/balajepalli84/oci_Cloud_Compass/releases/download/orm-ce20689672e41a20d08ca327d568cdf9a5d29606/compass-regional-rollout.zip" : null
}
