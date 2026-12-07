# Deploy Compass with OCI Resource Manager

1. In Resource Manager, create a stack from **Source code control system → GitHub**. Select this repository, branch **main**, working directory **terraform**, and Terraform **1.5.x**.
2. Select the deployment compartment and region. If deploying outside the tenancy home region, set **Tenancy home region** explicitly. Enter the Identity Domain URL. Keep **Deploy the bundled application** on and ingestion off.
3. Run **Plan**, review the resources, and **Apply** with a maximum of **1 parallel operation**. Terraform copies the verified release from the checkout to a private code bucket before creating the Functions. The Apply seeds the starter rules and deployment metadata automatically.
4. Open **admin_url** in the Apply job outputs and verify sign-in. Enable scheduled scans afterward. The built-in Audit connector applies only to home-region deployments.

The Apply identity must be authorized to create the scanner policy in the tenancy root and to provision and upload the stack's resources. The Git-managed code bucket allows Terraform to replace old release objects on upgrades. Each uploaded release has a checksum-based object name.
