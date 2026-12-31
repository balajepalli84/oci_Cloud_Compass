output "regional_audit_deploy_url" {
  description = "Deploy all READY non-home regions sequentially with this core release."
  value = length(oci_objectstorage_bucket.relay_registry) > 0 ? "https://cloud.oracle.com/resourcemanager/stacks/create?region=${var.region}&zipUrl=https://github.com/balajepalli84/oci_Cloud_Compass/releases/download/orm-7867164cc7973768b26056728bcb26f6cc4661ce/compass-regional-rollout.zip" : null
}
