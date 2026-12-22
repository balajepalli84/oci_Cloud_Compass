## Deploy OCI Cloud Compass

Sign in to the target tenancy and select its **home region**. Each deployment button opens Oracle Resource Manager with the matching package selected. Leave **Run apply** unchecked so you can review the plan first.

### First installation

[![Create the Compass home stack in Oracle Cloud](https://oci-resourcemanager-plugin.plugins.oci.oraclecloud.com/latest/deploy-to-oracle-cloud.svg)](https://cloud.oracle.com/resourcemanager/stacks/create?zipUrl=https://github.com/balajepalli84/oci_Cloud_Compass/releases/download/orm-6743b12d8252214c53485d061a0794a00c5f3ae6/compass-stack-home-region.zip)

Select the compartment, enter the Identity Domain URL and choose who may access the portal. Use Terraform 1.5.x at the ZIP root. Create the stack, review **Plan** and apply the saved plan with parallelism 1. Open `admin_url` to verify sign-in. Enable scheduled scans and Audit ingestion on that same stack, then plan and apply again.

### Add regional Audit for the first time

[![Create the regional Audit rollout in Oracle Cloud](https://oci-resourcemanager-plugin.plugins.oci.oraclecloud.com/latest/deploy-to-oracle-cloud.svg)](https://cloud.oracle.com/resourcemanager/stacks/create?zipUrl=https://github.com/balajepalli84/oci_Cloud_Compass/releases/download/orm-6743b12d8252214c53485d061a0794a00c5f3ae6/compass-regional-rollout.zip)

Stay in the home region. Enter the home stack's `regional_audit_registry_bucket` output. Select the regions you want, or leave the selection empty for all eligible subscriptions. Review the plan before applying. If you already have a rollout parent, reapply it to add missing regions.

### Update an existing deployment

**[Open existing stacks in Resource Manager](https://cloud.oracle.com/resourcemanager/stacks)**

Select the original stack and bookmark its details page for future updates. Keep its state, variables, region and layout. For Git, check the branch and revision before planning. For ZIP, use **Edit stack** with the matching download below. Review the plan for replacements, deletions and IAM changes before applying.

Update the home stack first. Update each existing regional child separately on its original stack. The rollout parent skips registered regions.

[Home ZIP](https://github.com/balajepalli84/oci_Cloud_Compass/releases/download/orm-6743b12d8252214c53485d061a0794a00c5f3ae6/compass-stack-home-region.zip) · [Regional relay ZIP](https://github.com/balajepalli84/oci_Cloud_Compass/releases/download/orm-6743b12d8252214c53485d061a0794a00c5f3ae6/compass-regional-audit.zip) · [Rollout parent ZIP](https://github.com/balajepalli84/oci_Cloud_Compass/releases/download/orm-6743b12d8252214c53485d061a0794a00c5f3ae6/compass-regional-rollout.zip)

For original all-in-one stacks, keep the [single-stack ZIP](https://github.com/balajepalli84/oci_Cloud_Compass/releases/download/orm-6743b12d8252214c53485d061a0794a00c5f3ae6/compass-stack.zip).
