# Compass data access

The live Functions application uses COMPASS_DATABASE=mysql for the viewer, admin, event, worker, orchestrator, fleet export and fleet ingest. The separate FinOps dashboard, custom checks and Object Storage archives were outside this change. The original DATA_BACKEND=nosql setting still selects the legacy document format. Its row operations use MySQL when COMPASS_DATABASE is mysql.

## Runtime contract

Use guard.db.connect and the repository methods. The typed repositories use table, get, write and query. A get returns a row and opaque version. A required conditional conflict rolls back the batch and returns false. Optional conflicts skip that operation. The writer updates the V3 resource child and dashboard projection in one transaction. The document and fleet adapters use mysql_rows.py. NoSQL is the default for environments without the new selector. Unknown selectors fail closed.

The data layer supports the current application query patterns. compile_select is an internal translator for repository-generated statements. Never pass user SQL into it. Supply all external values as parameters. Another database needs a session implementation, transaction handling and a compiler for the repository query subset. No cross-database replication runs.

The source namespace is COMPASS_DB_SOURCE=compass-iad. Each legacy source needs a distinct source ID. Typed rows additionally include tenant keys. The source ID is an application filter, not a database access-control boundary. Use additional account isolation before accepting mutually untrusted tenants.

## Runtime access

COMPASS_DB_SECRET points to the function's own OCI Vault secret with host, user and password. Do not use the administrator account for Functions. Connections use TLS with the public endpoint certificate pinned in function/guard/db/mysql_endpoint.pem. Verify and replace that pin before certificate rotation or a DB replacement. The inspected certificate expires on 16 December 2029. The client and database have separate OCI security groups with TCP 3306 allowed between them. Keep the DB resource principal's endpoint group membership policy.

The deployed role-specific archives differ from the local Git checkout. scripts/build_mysql_roles.py overlays only the database changes on the seven saved archives in the sibling reports/mysql-checkpoint folder. scripts/deploy_mysql.py verifies the base configuration and SHA-256 hashes before updating a function. The driver is pinned in release/linux-python312.lock. scripts/compass_mysql.sql captures the live schema, including write_version, expiry fields and indexes. It bootstraps an empty database. It is not an upgrade script.

## Operations

The Functions configuration and network changes were applied through OCI APIs. Reconcile the live archive versions, backend variables, secret references, policies and security groups before applying an older Terraform plan or deploying a local release bundle. Do not apply the original bootstrap loader to this live database. Migration scripts are in the sibling compass/scripts directory. mysql_reconcile.py skips rows marked by MySQL runtime writes. Review protected key conflicts before any future import.

The live views and repository predicates hide expired rows. No physical purge is scheduled by this migration. Plan archival or batched removal according to the retention policy. Monitor connection usage, storage, application logs and the one-day backup window on MySQL.Free. High availability is disabled.

## Recovery

Keep both code checkpoints and the original NoSQL tables. NoSQL becomes stale once MySQL accepts writes. For a fallback, stop new work at a controlled boundary, wait for in-flight workers, back up MySQL, replay the post-switch changes and remaining expirations into the selected target, verify the keys and versions, then change the backend and validate reads and writes before reopening traffic. The restore option in deploy_mysql.py restores code and configuration only. It cannot recover data on its own.

## Finding availability and Health & Operations

A missing resource in a successful in-scope inventory or an explicit terminal lifecycle observation keeps the finding in the existing NOT_FOUND state. Health & Operations calls that state Inaccessible. The worker retains the finding key, first observation, last missing check and repeat count in the existing shard state. The dead letter queue is a view of the last full scan's summaries. A later successful evaluation restores the finding or resolves it if the resource is compliant. A failed compartment read, missing permission or partial credential read still needs investigation.

After deployment, run a full scan to populate the queue. Existing resolved history stays unchanged. The read-only Python examples use the local OCI profile selected through OCI_PROFILE. They reproduce supported SDK reads and never include Compass credentials.

When provisioning a new environment, set COMPASS_MYSQL_HOST to the private MySQL endpoint before running scripts/provision_mysql.py.
