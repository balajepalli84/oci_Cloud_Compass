
import re
import oci

from guard.plugin_api import Violation, scan_check


def check_resources(ctx):
    """Validate Schedule.Anyday defined tag using RQS."""

    tag_namespace = "Schedule"
    tag_key = "Anyday"
    pattern = re.compile(r"^0\,|\,0\,|,0$")

    search = ctx.client(
        oci.resource_search.ResourceSearchClient
    )

    compartment_ids = set(ctx.compartment_ids)

    query = oci.resource_search.models.StructuredSearchDetails(
        query="query all resources",
        type="Structured",
        matching_context_type="NONE"
    )

    resources = ctx.list_all(
        search.search_resources,
        search_details=query
    )

    for resource in resources:

        # Respect the compartment scope configured in Compass
        if resource.compartment_id not in compartment_ids:
            continue

        lifecycle = resource.lifecycle_state
        if (lifecycle or "").strip().upper() in {"DELETED", "TERMINATED"}:
            continue

        defined_tags = resource.defined_tags or {}
        freeform_tags = resource.freeform_tags or {}

        namespace_tags = defined_tags.get(tag_namespace, {})
        tag_value = namespace_tags.get(tag_key)

        # Validate namespace, key and value
        if tag_namespace not in defined_tags:
            reason = "Tag namespace Schedule is missing"

        elif tag_key not in namespace_tags:
            reason = "Tag key Schedule.Anyday is missing"

        elif not isinstance(tag_value, str) or not pattern.search(tag_value):
            reason = "Schedule.Anyday value does not match regex"

        else:
            continue

        yield Violation(
            message=reason,
            resource_id=resource.identifier,
            resource_name=resource.display_name,
            compartment_id=resource.compartment_id,
            details={
                "resource_type": resource.resource_type,
                "region": ctx.region,
                "lifecycle_state": lifecycle,
                "tag_namespace": tag_namespace,
                "tag_key": tag_key,
                "current_tag_value": tag_value,
                "expected_regex": pattern.pattern,
                "defined_tags": defined_tags,
                "freeform_tags": freeform_tags
            }
        )


@scan_check('tag_002', scope="regional")
def scan(ctx):
    yield from check_resources(ctx)
