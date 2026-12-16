# Deploy and update Compass

Give customers the [release branch](https://github.com/balajepalli84/oci_Cloud_Compass/tree/release) and the [release notes](https://github.com/balajepalli84/oci_Cloud_Compass/releases). The Git provider uses `https://github.com/balajepalli84/oci_Cloud_Compass.git` and branch `release`. A customer authorizes the initial connection and each Apply in their own tenancy. Publishing a revision does not run jobs in customer tenancies.

## Choose the same component on every update

| Stack | Git working directory | Matching ZIP |
| --- | --- | --- |
| New home core | `deploy/home` | `compass-stack-home-region.zip` |
| Parent for sequential regional Audit | `deploy/rollout` | `compass-regional-rollout.zip` |
| One separately managed regional relay | `deploy/relay` | `compass-regional-audit.zip` |
| Original all-in-one deployment | `terraform` | `compass-stack.zip` |

For a new installation, [connect OCI Resource Manager to Git](https://docs.oracle.com/en-us/iaas/Content/ResourceManager/Tasks/create-stack-git.htm) in the tenancy home region. Use Terraform 1.5.x. Follow [setup and sign-in](../README.md#create-the-stack-and-verify-it) for the home core. For regional coverage, enable ingestion and pass the home output `regional_audit_registry_bucket` to the rollout parent. The parent provisions separate ZIP-backed child stacks. Keep one parent per core. Do not add a second relay for a region it already manages.

## Upgrade in place

**[Open existing Resource Manager stacks](https://cloud.oracle.com/resourcemanager/stacks)** in the original deployment region. Select the customer's stack and bookmark its details page for direct access next time. Oracle's [Deploy to Oracle Cloud button](https://docs.oracle.com/en-us/iaas/Content/ResourceManager/Tasks/deploybutton.htm) starts a new stack. Use the existing stack for every retry and upgrade.

1. Record the last successful job, source commit or ZIP tag, working directory, input overrides and component versions. Protect state and backups as secrets. Verify that restore procedures cover the data stores before any migration.
2. Match the Git deployment commit in the release notes. Its `deploy/REVISION` file identifies the application commit used in the `orm-<commit>` ZIP tag. For ZIPs, download the matching asset and `SHA256SUMS` from that release. Verify the package hash and GitHub provenance before upload.
3. Open the **existing** stack. Keep the same state, compartment, resource prefix, region, vault, identity settings and working directory. Git customers run a fresh Plan. ZIP customers [replace the configuration](https://docs.oracle.com/en-us/iaas/Content/ResourceManager/Tasks/update-stack-tf-config.htm) on that stack and plan. Leave automatic Apply off. Explicit archive overrides such as `code_object` can keep the affected Functions on separately managed code.
4. Run the core first. Confirm the revision, IAM changes, versioned code object and affected Functions. Stop for unexpected replacements, deletes or access changes. Apply the reviewed saved plan with parallelism 1. For restricted access, verify membership in the portal group and the separate administrators group before switching. Test a permitted user, a nonmember and an administrator.
5. Update each existing regional child on its original stack with the matching relay ZIP, preserving its target region. For a Git-backed individual relay, use its existing Git directory. Update the parent for new subscriptions. **The parent skips registered regions** and only automates additions and the documented failed-relay recovery. Do not switch a single-stack installation to the split layout during an upgrade.
6. Verify `admin_url`, customer rules, a scan, a watched event ID from every active region, and any enabled FinOps and Fleet deliveries. Record the resulting job IDs. If the release branch advances between components, stop and confirm the matching revisions before continuing.

## Production checks

- Set **Maximum number of parallel operations** to **1** on the saved-plan Apply in Resource Manager. Compass waits 16 seconds after each NoSQL table, replica or index creation and before an index removal. Allow extra time for a fresh installation. These pauses use the Linux `sleep` command in the job runner. In-place changes use the provider's retry policy. Concurrent jobs or external cleanup utilities share the regional DDL limit, so avoid running them together. If throttled, let the retry finish and review a fresh plan on the original stack if necessary. Never drop a table to clear a throttle.
- Rehearse in an isolated tenancy with the same storage backend and access settings. Record the current table names, bucket names, rule and suppression counts, administrator group and a sample of recent finding and Audit IDs. Protect any exported data and state in the customer's approved backup location. Verify a restore into isolated storage before scheduling a production change.
- Keep the current sign-in mode. For restricted installations, confirm the access group exists, both Functions can verify membership, and administrators belong to both groups. For an existing customer-managed app without domain-wide access, set the portal group before upgrading. Signed-in users outside that group will lose access. Do not enable domain-wide access just to bypass a failed group check.
- Check for changes to table schemas, retention periods, vault keys, secrets and IAM. Terraform rejects planned destruction or replacement of protected tables and durable buckets while their resource blocks remain configured. A blocked plan requires review. These safeguards cannot prevent expiry, out-of-band changes or deletion after resource blocks are removed.
- After Apply, compare `bundled_application_sha256` with `release/compass-console-release.zip.sha256` at the approved Git revision. Check separately managed Function overrides independently. Confirm the pre-upgrade sample records, customer settings, disabled rules and suppressions remain intact. Account for new built-in rules separately from customer edits. Stop the rollout if records are missing, sign-in fails or any expected delivery stops.

## Recovery

Stop further deployments on failure. Inspect the failed job and replan on the same stack. To roll back code, use the last compatible release ZIP or a controlled Git branch at the previous deployment commit, then review a fresh plan. Restoring code cannot reverse data changes. Assess schema compatibility and recover data separately if required. Never destroy the stack to retry an upgrade.

## Publisher checks

Only the promotion job writes releases. It builds the Git directories from the same four package definitions and publishes ZIPs, checksums, provenance and an application SBOM before advancing `release`. The tagged application commit is the parent of the deployment commit. If publication succeeds but the branch push fails, hold distribution until the release notes and branch agree.

Protect `main`, `release` and `orm-*` tags. Require reviewed changes to workflows, IAM, provider locks and dependency locks. Use a staging tenancy for fresh installs, upgrades and rollback drills before broad distribution. Monitor advisories for the Linux lock file, UI packages and provider versions. Treat custom Python checks as trusted code and restrict both submitter and reviewer access.
