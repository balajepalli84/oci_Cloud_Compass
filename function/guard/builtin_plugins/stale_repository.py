"""Daily scan of OCI Container Registry push activity."""
from datetime import datetime, timedelta, timezone

from oci.artifacts import ArtifactsClient

from guard.plugin_api import scan_check
from guard.registry_activity import stale_push


@scan_check("stale_repository", scope="regional")
def scan(ctx):
    registry = ctx.client(ArtifactsClient)
    now = datetime.now(timezone.utc)
    for cid in ctx.compartment_ids:
        for summary in ctx.list_all(registry.list_container_repositories, cid, lifecycle_state="AVAILABLE"):
            if summary.time_created and now - summary.time_created < timedelta(days=90):
                continue
            repo = registry.get_container_repository(summary.id).data
            violation = stale_push(repo, now)
            if violation:
                yield violation
