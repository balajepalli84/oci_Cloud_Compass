"""Read-only OCI lookups shared by several CIS checks (sections 1.14, 4 and 6).

Every function takes the plugin ctx and returns plain dicts/sets. Results are cached per process for a few
minutes, keyed by tenancy and region, so the ~15 monitoring checks of one scan run share one set of API calls.
"""
from __future__ import annotations

import json
import time

import oci
import oci.ons

CACHE_SECONDS = 600
_cache: dict = {}


def _cached(ctx, kind: str, region: str | None, load):
    key = (ctx.tenancy_id, region, kind, int(time.time() // CACHE_SECONDS))
    if key not in _cache:
        for old in [k for k in _cache if k[3] != key[3]]:
            _cache.pop(old, None)
        _cache[key] = load()
    return _cache[key]


def _compartments(ctx) -> list[str]:
    return [ctx.tenancy_id, *[c for c in ctx.tree.by_id if c != ctx.tenancy_id]]


def _search(ctx, region: str, query: str) -> list:
    client = ctx.client(oci.resource_search.ResourceSearchClient, region=region)
    details = oci.resource_search.models.StructuredSearchDetails(type="Structured", query=query, matching_context_type="NONE")
    return ctx.list_all(client.search_resources, details)


# ---------------------------------------------------------------- identity (home region)
def dynamic_group_rules(ctx) -> list[str]:
    """Matching rules of every ACTIVE dynamic group in the tenancy (1.14)."""
    def load():
        ident = ctx.client(oci.identity.IdentityClient, region=ctx.home_region)
        return [g.matching_rule for g in ctx.list_all(ident.list_dynamic_groups, ctx.tenancy_id)
                if g.lifecycle_state == "ACTIVE"]
    return _cached(ctx, "dynamic_groups", None, load)


def tag_default_values(ctx) -> list[str]:
    """Values of the ACTIVE tag defaults attached to the root compartment (4.1)."""
    def load():
        ident = ctx.client(oci.identity.IdentityClient, region=ctx.home_region)
        return [t.value for t in ctx.list_all(ident.list_tag_defaults, compartment_id=ctx.tenancy_id)
                if t.lifecycle_state == "ACTIVE"]
    return _cached(ctx, "tag_defaults", None, load)


# ---------------------------------------------------------------- notifications and events (per region)
def has_active_subscription(ctx, region: str) -> bool:
    """CIS 4.2 needs one positive match, not an exhaustive regional inventory."""
    ons = ctx.client(oci.ons.NotificationDataPlaneClient, region=region)
    for cid in _compartments(ctx):
        if ctx.time_remaining() <= 0:
            raise TimeoutError("Notifications inventory exceeded the scan time budget")
        if any(s.lifecycle_state == "ACTIVE" for s in ctx.list_all(ons.list_subscriptions, cid)):
            return True
    return False


def subscriptions(ctx, region: str) -> list[dict]:
    """Every Notifications subscription in the region: {id, topic_id, lifecycle_state, protocol}."""
    def load():
        ons = ctx.client(oci.ons.NotificationDataPlaneClient, region=region)
        return [{"id": s.id, "topic_id": s.topic_id, "lifecycle_state": s.lifecycle_state, "protocol": s.protocol}
                for c in _compartments(ctx) for s in ctx.list_all(ons.list_subscriptions, c)]
    return _cached(ctx, "subscriptions", region, load)


def event_types(condition: str | None) -> set[str]:
    """The eventType list of an Events rule condition, lower-cased (Oracle's script parses it the same way)."""
    try:
        parsed = json.loads((condition or "").lower().replace("'", '"'))
    except ValueError:
        return set()
    found = parsed.get("eventtype") if isinstance(parsed, dict) else None
    return set([found] if isinstance(found, str) else found or [])


def root_event_rules(ctx, region: str) -> list[dict]:
    """ACTIVE Events rules in the root compartment: {id, name, event_types, actions:[{type, topic_id, enabled}]}."""
    def load():
        events = ctx.client(oci.events.EventsClient, region=region)
        out = []
        for r in ctx.list_all(events.list_rules, ctx.tenancy_id, lifecycle_state="ACTIVE"):
            rule = events.get_rule(r.id).data
            actions = rule.actions.actions if rule.actions else []
            out.append({"id": r.id, "name": r.display_name, "enabled": r.is_enabled, "event_types": event_types(r.condition),
                        "actions": [{"type": a.action_type, "topic_id": getattr(a, "topic_id", None), "enabled": a.is_enabled}
                                    for a in actions]})
        return out
    return _cached(ctx, "event_rules", region, load)


def cloud_guard_reporting_region(ctx) -> str:
    """The Cloud Guard reporting region; the home region when Cloud Guard is not configured (4.15)."""
    def load():
        try:
            cg = ctx.client(oci.cloud_guard.CloudGuardClient, region=ctx.home_region)
            return cg.get_configuration(ctx.tenancy_id).data.reporting_region or ctx.home_region
        except oci.exceptions.ServiceError:
            return ctx.home_region
    return _cached(ctx, "cg_region", None, load)


class LogInventoryUnavailable(RuntimeError):
    """All resource checks using this regional log inventory share this failure."""


# ---------------------------------------------------------------- logging (per region)
def service_logs(ctx, region: str) -> list[dict]:
    """ACTIVE service logs in the region: {id, name, service, resource, category, capture_filter}."""
    def load():
        logging_client = ctx.client(oci.logging.LoggingManagementClient, region=region)
        out = []
        for group in _search(ctx, region, "query loggroup resources"):
            if getattr(group, "lifecycle_state", None) in {"DELETED", "DELETING"}:
                continue
            try:
                logs = ctx.list_all(logging_client.list_logs, group.identifier)
            except oci.exceptions.ServiceError as exc:
                raise LogInventoryUnavailable(f"Cannot read logs for {group.identifier} in {region}: {exc}") from exc
            for log in logs:
                if log.lifecycle_state != "ACTIVE" or log.log_type != "SERVICE" or not log.configuration:
                    continue
                source = log.configuration.source
                params = source.parameters if isinstance(source.parameters, dict) else {}
                out.append({"id": log.id, "name": log.display_name, "service": source.service,
                            "resource": source.resource, "category": source.category,
                            "capture_filter": params.get("capture_filter")})
        return out
    try:
        return _cached(ctx, "service_logs", region, load)
    except oci.exceptions.ServiceError as exc:
        raise LogInventoryUnavailable(f"Cannot read the regional service log inventory in {region}: {exc}") from exc


# ---------------------------------------------------------------- compartments and root resources (6.x)
def compartment_names(ctx) -> list[str]:
    """Names of the ACTIVE non-root compartments (6.1)."""
    return [c.name for cid, c in ctx.tree.by_id.items() if cid != ctx.tenancy_id]


ROOT_RESOURCE_QUERY = ("query VCN, instance, volume, bootvolume, filesystem, bucket, autonomousdatabase, database, "
                       "dbsystem resources where compartmentId = '{tenancy}'")


def root_resources(ctx, region: str) -> list[dict]:
    """Resources created directly in the root compartment (6.2): {id, name, type}."""
    def load():
        return [{"id": r.identifier, "name": r.display_name, "type": r.resource_type}
                for r in _search(ctx, region, ROOT_RESOURCE_QUERY.format(tenancy=ctx.tenancy_id))
                if (r.lifecycle_state or "").upper() not in ("TERMINATED", "DELETED")]
    return _cached(ctx, "root_resources", region, load)
