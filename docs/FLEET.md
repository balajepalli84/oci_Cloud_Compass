# Operate a Compass fleet

Install one updated Compass core as the **master** and update each participating core as a **source**. The master also publishes its own scheduled full scans. Remote sources send aggregates to a new route on the master's existing API Gateway. Only central Compass administrators can read Fleet screens. Evidence and resource-level investigation use the source portal's existing permissions.

## 1. Upgrade the central core

1. In the master home region, update the **existing home core** Resource Manager stack to the verified Fleet-enabled release. Preserve the stack type, working directory, existing variables and managed resource identities. Use the matching home-region or original multiregion package for that stack. For a Git-based stack choose the verified release revision. The README describes the normal release workflow.
2. Set `fleet_mode=master`, enable the existing signed-in Admin portal and NoSQL backend, and set `activate_ingestion=true` for scheduled delivery. If this installation pins separate orchestrator, worker, viewer, or Admin archives, upgrade all four to the Fleet-compatible build. An older viewer lacks the Fleet tab and an older worker cannot produce terminal receipts.
3. Set `fleet_domain` to the central publishing Identity Domain HTTPS origin. It defaults to the master's login domain. Read `/.well-known/openid-configuration` on that domain and set `fleet_issuer` to its exact issuer, including any trailing slash. Verify its published JWKS is reachable by the gateway and Functions. Set `fleet_audience` and `fleet_scope` to the resource application values described below.
4. Plan the update. Expect three protected NoSQL tables, two Functions (fleet ingest and export), one delivery schedule when ingestion is enabled, scoped IAM and the new deployment on the existing gateway. Review existing production archive overrides and any unrelated replacements before applying the saved plan. If IAM is managed externally, provision the role-specific statements from `terraform/fleet.tf`. To disable publishing temporarily, pause the fleet-delivery resource schedule. The table resources have deletion protection.
5. Copy the `fleet_ingest_url` output. The master can collect itself immediately after local enrollment. Remote sources additionally need OAuth clients. A central administrator reaches the UI at `https://<master-gateway>/admin/#fleet`.

## 2. Set up machine authentication

In the **master's** Identity Domain, create and activate one **Confidential Application** configured as a **resource server**. Use the exact primary audience and publishing scope configured on the master. The Terraform defaults are `urn:compass:fleet` and `urn:compass:fleet:publish`. If the console asks for a scope suffix, confirm the resulting full scope matches `fleet_scope` on both ends.

In that same master Identity Domain, create and activate one **Confidential Application** configured as a **client** for each remote source. Enable **Client credentials**, select **Specific** authorized resources, and grant the Fleet publishing scope. Record the Client ID and Client Secret. The master verifies the signed client ID against its registry on every upload. [Configure a confidential application](https://docs.oracle.com/en-us/iaas/Content/Identity/applications/add-confidential-application.htm) · [Grant access to a specific scope](https://docs.oracle.com/en-us/iaas/Content/Identity/applications/access-resources-specific-scopes.htm)

On the **source** stack, choose one credential input method.

| Method | Source stack inputs |
| --- | --- |
| Create the Vault secret through Terraform | Enter `fleet_client_id` and `fleet_client_secret`. Leave `fleet_publisher_secret_id` empty. Terraform creates `<prefix>-fleet-publisher` in the source Compass compartment. To reuse the configured Compass Vault and key, leave both Fleet Vault fields empty. To use a dedicated source Vault, set both `fleet_publisher_vault_id` and `fleet_publisher_key_id` to that Vault and one of its enabled AES keys. |
| Use a secret created directly in Vault | Create a secret in the source Compass compartment with the following JSON as its plain-text content. Set `fleet_publisher_secret_id` to its OCID and leave both credential fields empty. |

```json
{"client_id":"<source-specific OAuth client ID>","client_secret":"<source-specific secret>"}
```

Terraform masks the client secret in normal output when you enter it as an input. The secret can still be retained in Terraform state and saved plans. Use the existing Vault secret OCID method when credentials must stay out of Terraform state. With either method the exporter receives the secret OCID and reads the current secret version at delivery time. For rotation under the same client ID, update `fleet_client_secret` and apply for a Terraform-managed secret, or add a current version directly in Vault for an existing secret. [Oracle guidance on sensitive Terraform data](https://docs.oracle.com/en-us/iaas/Content/dev/terraform/storing-sensitive-data.htm)

## 3. Enroll the expected tenancies

Run the repository's enrollment helper under an operator profile for the **master**. Use Python 3.12 with the OCI Python SDK installed. The operator needs read/use NoSQL rows on the master registry. The helper supports OCI config and security-token profiles. Keep the same publisher and start date when updating metadata. Choose the first **UTC scan-start date** to count in coverage.

```powershell
python scripts/fleet_enroll.py --profile compass --region us-ashburn-1 `
  --compartment <master-compartment-ocid> --publisher local --tenancy <master-tenancy-ocid> `
  --name "Central Compass" --owner "Cloud Operations" --environment Production `
  --portal https://<master-gateway>/admin/ --start 2026-12-15
```

For each remote, run the same helper with its client ID, its tenancy OCID and its authenticated source portal. The OCI profile, region and compartment still point to the master.

```powershell
python scripts/fleet_enroll.py --profile compass --region us-ashburn-1 `
  --compartment <master-compartment-ocid> --publisher <remote-client-id> --tenancy <remote-tenancy-ocid> `
  --name "Payments production" --owner "Payments Operations" --environment Production `
  --portal https://<source-gateway>/admin/ --start 2026-12-15 --grace-hours 6
```

The deadline is midnight UTC **after** the cycle date plus the configured grace hours. For a December 15 cycle and six hours of grace, it is December 16 at 06:00 UTC. Choose the date shown in each scan's UTC run ID, even when local operators call it the previous evening's scan. Enrollment is independent of successful delivery, so a silent source appears in coverage. Re-run with `--retire YYYY-MM-DD` and the original start date to stop uploads immediately and exclude that source starting on the specified cycle. Also deactivate its OAuth client.

## 4. Upgrade each remote Compass

1. Apply the same compatible release to that source's **existing core stack**, using `fleet_mode=source`. Confirm the stack uses NoSQL. Keep the source's existing scan configuration.
2. Set `fleet_source_endpoint` to the master's complete `https://…/fleet-ingest/v1/reports` output, `fleet_domain` to the master publishing domain and `fleet_scope` to the exact granted scope. Configure one of the credential methods in section 2. The exporter needs outbound HTTPS access to the central token endpoint and master gateway. For private gateways provide the corresponding private network path and DNS.
3. Enable scheduled ingestion and apply the reviewed plan. Expect one new exporter Function, a delivery schedule, scoped access to the source findings store and secret, and an updated scan implementation. New fleet tables are provisioned only on the master.
4. Observe the next scheduled full scan or synchronously invoke the source orchestrator with an empty JSON object to intentionally run the complete scheduled path. That invocation starts a normal full scan with the tenancy's usual resource usage. The portal's manual Run now, one-rule and one-alert runs are excluded. After workers finish, allow one hourly delivery interval. Each tenancy has a stable minute within the hour. To retry sooner, invoke the **fleet-export** Function with `{}`. Its result gives the number published. Repeating after success returns zero.

## 5. Consume the data

Open **Fleet → Overview** in the master. Select the UTC scan date. Coverage counts expected roster members with a complete run. The severity cards sum distinct active findings from their selected complete runs. A zero from a complete scan is a measured value. A dash means there is no complete result for that cycle. **Latest attempt** can show Partial while the counts come from an earlier complete run in the same cycle. The table identifies that complete run.

* **Tenancies** shows each expected tenancy with owner, environment and risk. Select a row for its coverage, latest attempt, specific run reports and recent history. A prior complete result in the detail view is labeled with its own cycle. Select a rule ID to search the source Compass Findings screen. The source shows current results and may require a separate sign-in.
* **Rules** loads rule totals from complete master receipts for the selected cycle. Rules with identical IDs and definition fingerprints are grouped. Select a rule to list affected tenancies. The screen displays the affected and assessed tenancy counts independently.
* **Reporting health** shows Missing, Pending, Partial and Failed latest attempts. The expected roster supplies missing rows. Owners can distinguish an absent upload from a run that actually reported incomplete coverage.

For a consumer running within the existing **central admin web session**, GET the following relative URLs. The signed-in administrator role is required for every route. For example, browser developer tools can inspect `await (await fetch('/admin/api/admin/fleet-overview?cycle=2026-12-15')).json()` on the central portal. A machine publishing token only permits upload.

| Read | Parameters | Result |
| --- | --- | --- |
| `/admin/api/admin/fleet-overview` | `cycle=YYYY-MM-DD` | Expected tenancies, selected complete counts, latest status, due time, and owner |
| `/admin/api/admin/fleet-run` | `source=<URL-encoded tenancy OCID>&run=<run ID>` | Immutable submitted coverage and rule facts |
| `/admin/api/admin/fleet-history` | `source=<tenancy OCID>&cycle=YYYY-MM-DD` | Up to 32 recent run receipts through the selected cycle |
| `/admin/api/admin/fleet-trend` | End `cycle=YYYY-MM-DD` and `days=7` or `30` | Daily Critical and High totals with each day's complete and expected tenancy counts. In Overview, choose **Fleet history** and select a date to open its tenancies. |
| `/admin/api/admin/fleet-rules` | `cycle=YYYY-MM-DD`, then `after=<returned cursor>` | Rule facts from up to eight complete tenancies per page. Continue until `after` is null. |

Approved central reporting jobs can also read the three new NoSQL tables with a **read-only** OCI principal. `compass_fleet_registry` binds publisher to tenancy and expected enrollment interval. `compass_fleet_daily` contains one master row per cycle and source, with separate latest-attempt and complete snapshots. `compass_fleet_runs` stores immutable payloads, digests and receipt times. Daily and run rows have a 90-day TTL. Join the roster to daily rows so missing tenancies remain visible. For Critical counts use `complete.counts.CRITICAL` for rows with a complete run. Do not sum every receipt from the same tenancy and cycle. Registry ownership and labels reflect current metadata when historical cycles are viewed.

For example, the following NoSQL query returns both the latest attempt and the selected complete run for one cycle. Run it in the master's NoSQL Table Explorer using the data compartment and region that own the tables.

```sql
SELECT d.source, d.latest.state AS latest_state, d.complete.run AS measured_run,
       d.complete.counts.CRITICAL AS open_critical, d.complete.counts.HIGH AS open_high
FROM compass_fleet_daily d
WHERE d.cycle = '2026-12-15'
```

For automated integrations, the supported machine contract is `POST /fleet-ingest/v1/reports` with `Content-Type: application/json` and `Authorization: Bearer <publisher-access-token>`. Obtain the token from the master domain's `/oauth2/v1/token` using HTTP Basic client authentication, `grant_type=client_credentials` and the exact full publishing scope. The built-in exporter does this automatically. Here is the shape of a complete report. Substitute the enrolled tenancy, a real recent scan and the rule fingerprint generated by the exporter.

```json
{
  "schema": 1,
  "tenancy": "<source tenancy OCID>",
  "run": "20261215T020000Z-ab12",
  "cycle": "2026-12-15",
  "state": "Complete",
  "planned": 12,
  "completed": 12,
  "rules": [
    {"id":"EXAMPLE-01","version":"0123456789abcdef","severity":"HIGH",
     "open":3,"new":1,"resolved":2,"suppressed":0}
  ]
}
```

`open` includes `new`. Partial and Failed reports supply job counts and an empty rules array. A successful HTTP 200 response contains `status=published`, the run ID and the SHA-256 digest of canonical JSON. The source records that acknowledgment. A retry must use the same sealed report. The browser read API and the publishing API have separate credentials.

## 6. Verify a pilot and troubleshoot delivery

Start with the master and one remote. Check that a central viewer cannot read the fleet API, the admin sees both enrollments, each has the expected run ID, and source and master rule counts reconcile for that run. Confirm re-invoking the exporter preserves totals. Compare against the same UTC scan, active rule set and suppression snapshot. The rolling local seven-day overview can show a different population.

The local source stores a pending marker under `fleet-outbox/<UTC-date>/<run>/pending`, then an immutable aggregate `sealed`, then an `ack` after master publication. Per-worker receipts and frozen manual states stay private under `runs/<run>/`. Incomplete runs have 12 hours to finish or recover before the exporter seals a Partial or Failed health report. A run that dies before creating its manifest appears as Missing. A scheduled exporter retries the previous seven UTC dates and today. Check Function logs and the age of unacknowledged reports when a source misses its deadline.

| Symptom | What to check |
| --- | --- |
| Fleet tab absent | Central `fleet_mode`, deployed UI and Admin archives, verified administrator membership, and `whoami.fleet` |
| Pending or Missing | UTC cycle, enrollment dates, scan schedule, manifest, worker receipts, exporter schedule and local ack |
| 401 on publish | Token endpoint, credential version, exact issuer/audience and gateway JWKS access |
| 403 on publish | Full granted scope, enrolled client ID, source tenancy OCID, registry enabled flag and local secret-read permission |
| 409 | The same run ID already has a different immutable digest. Compare the source sealed record and original master receipt. |
| 413 or 422 | V1 accepts one JSON payload up to 400,000 bytes with up to 3,000 rule rows. Inspect schema, bounds, rule identifiers and seven-day acceptance window. |
| Repeated 5xx or throttling | Exporter and ingest logs, source and master NoSQL capacity, gateway reachability and master IAM. Restored service resumes through the scheduled retry. |

The v1 endpoint acknowledges a report only after its immutable receipt and master projection are both durable. Re-posting the same payload repairs an interrupted projection. A selected complete run supplies scoped findings, new/resolved transitions and suppression counts. Raw resource inventories, Audit events, evidence, actor identities and credentials stay local.
