# Fleet cross-tenancy NoSQL permissions

A source Fleet exporter can use its OCI Function resource principal to call `UpdateRow` in the master tenancy. Each source gets one dedicated landing table in the master Compass compartment. Apply the source **Endorse** and master **Admit** policies at their respective tenancy roots. The grant covers the exact Function OCID, table OCID and source-specific table name, `NOSQL_ROWS_INSERT` permission and `UpdateRow` operation. [Oracle cross-tenancy NoSQL access](https://docs.oracle.com/en/cloud/paas/nosql-cloud/kicvs/index.html) · [NoSQL permission reference](https://docs.oracle.com/en/cloud/paas/nosql-cloud/odsql/)

This module provisions the IAM policies for a direct-write pilot. The currently released Fleet exporter submits OAuth-authenticated HTTP reports. A direct-write exporter and a central landing-table importer are required before the policies can carry nightly scans into the dashboard. The master Functions own the registry, daily and runs tables.

## Install the two policies

1. In the master, create a dedicated landing table for the source using the name below. Record its table OCID, compartment OCID and region. The policy verifies both the table OCID and the source-specific name. OCI NoSQL IAM scopes by table, so a writer on a shared table could update another publisher's rows. [NoSQL permission reference](https://docs.oracle.com/en/cloud/paas/nosql-cloud/odsql/)
2. In the source, identify the deployed Fleet exporter Function OCID. Collect both tenancy OCIDs. Both tenancies must be subscribed to the landing table's region. If the exporter runs in another region, its NoSQL SDK client must explicitly target the master table region. [Oracle cross-tenancy NoSQL access](https://docs.oracle.com/en/cloud/paas/nosql-cloud/kicvs/index.html)
3. Apply the module twice using separate Terraform state and provider sessions, one authenticated to each tenancy's IAM home region. Use identical publisher inputs and set `side` to match the authenticated tenancy. The policy is attached to that tenancy's root. [OCI cross-tenancy policy attachment](https://docs.oracle.com/en/learn/cross-tenency-ch-stream/index.html)

Derive the landing table name from the first 16 lowercase hex characters in the SHA-256 hash of the source tenancy OCID. This Python 3 command returns the exact name.

```powershell
python -c "import hashlib, sys; print('compass_fleet_inbox_' + hashlib.sha256(sys.argv[1].encode()).hexdigest()[:16])" "<source tenancy OCID>"
```

```hcl
terraform {
  required_providers {
    oci = { source = "oracle/oci", version = "~> 9.15.0" }
  }
}

provider "oci" {
  auth                = "SecurityToken"
  config_file_profile = "<profile for the tenancy selected by side>"
  region              = "<that tenancy's IAM home region>"
}

module "fleet_publisher" {
  source = "<local Compass checkout>/terraform/modules/fleet_cross_tenancy"
  side   = "source" # Use "master" in the separate master state.
  publisher = {
    source_tenancy_ocid     = "<source tenancy OCID>"
    exporter_function_ocid = "<source Fleet exporter Function OCID>"
    master_tenancy_ocid     = "<master tenancy OCID>"
    master_compartment_ocid = "<master Compass data compartment OCID>"
    landing_table_ocid      = "<master landing table OCID dedicated to this source>"
  }
}
```

For an IAM administrator applying the equivalent statements manually, put each pair in a single policy. Use the same IDs in both.

**Source tenancy root**

```text
Define tenancy FleetMaster as <master tenancy OCID>
Endorse any-user to use nosql-rows in tenancy FleetMaster where all {request.principal.type = 'fnfunc', request.principal.id = '<source exporter Function OCID>', target.nosql-table.id = '<dedicated landing table OCID>', target.nosql-table.name = '<derived landing table name>', request.permission = 'NOSQL_ROWS_INSERT', request.operation = 'UpdateRow'}
```

**Master tenancy root**

```text
Define tenancy FleetSource as <source tenancy OCID>
Admit any-user of tenancy FleetSource to use nosql-rows in compartment id <master Compass compartment OCID> where all {request.principal.type = 'fnfunc', request.principal.id = '<source exporter Function OCID>', target.nosql-table.id = '<dedicated landing table OCID>', target.nosql-table.name = '<derived landing table name>', request.permission = 'NOSQL_ROWS_INSERT', request.operation = 'UpdateRow'}
```

The source can insert or update rows in its assigned table. NoSQL maps SQL `INSERT`, `UPSERT` and `UPDATE` to the same operation for authorization. The policy grants no row reads, deletes, table management or writes to other tables. Use a conditional `IF_ABSENT` write for routine delivery retries. OCI evaluates that option within `UpdateRow`, so the IAM grant itself does not enforce insert-only semantics. [NoSQL REST permission mapping](https://docs.oracle.com/en/cloud/paas/nosql-cloud/odsql/)

## Verify and revoke

Test with the **exporter Function's resource principal**. Confirm `UpdateRow` works for that publisher's landing table. Confirm a write to a separate test table and a read of the landing table are denied. Repeat the legitimate conditional write and confirm the stored report is unchanged. Revoke access at the master by removing the source's Admit policy and then remove its source Endorse policy. If the Function or table is replaced, update both sides to the new OCIDs.

## Capacity and isolation

Use this policy pair for a pilot with a small number of tenancies. At 500 sources, the master would need one Define/Admit pair per source and one landing table per publisher. OCI documents a hard limit of 500 IAM statements along a compartment hierarchy, including its root, and a default limit of 30 NoSQL tables per region. This per-source pattern exceeds the IAM limit at 500 sources and requires a different admission model before expansion. [OCI IAM statement limits](https://docs.oracle.com/en-us/iaas/Content/Identity/policymgmt/policy-limits-compartment-hierarchy.htm) · [NoSQL service limits](https://docs.oracle.com/en/cloud/paas/nosql-cloud/catalog/oracle-nosql-database-cloud-service.pdf#page=69)
