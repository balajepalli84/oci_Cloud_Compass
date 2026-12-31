output "regional_audit_deploy_url" {
  description = "Deploy all READY non-home regions sequentially with this core release."
  value = length(oci_objectstorage_bucket.relay_registry) > 0 ? "https://cloud.oracle.com/resourcemanager/stacks/create?region=${var.region}&zipUrl=https://github.com/balajepalli84/oci_Cloud_Compass/releases/download/orm-75d95d1e26298618e9eff59c03e25320ad4194fd/compass-regional-rollout.zip" : null
}
