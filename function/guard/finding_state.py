from datetime import date, datetime, timezone

SUPPRESSIONS = "suppressions.json"
RESOURCE_TRACKERS = "resource-trackers.json"


def legacy_trackers(items: dict) -> dict:
    """Carry forward the latest saved finding tracker for each resource."""
    candidates = {}
    for key, item in items.items():
        if "owner" not in item and "ticket" not in item:
            continue
        parts = key.split("|", 2)
        resource_id = item.get("resource_id") or (parts[1] if len(parts) > 1 else None)
        if not resource_id:
            continue
        stamp = max((entry.get("at") or "" for entry in (item.get("history") or [])
                     if entry.get("action") == "updated ownership"), default=item.get("at") or "")
        previous = candidates.get(resource_id)
        if previous is None or (stamp, key) > previous[0]:
            candidates[resource_id] = ((stamp, key), {"owner": item.get("owner", ""), "ticket": item.get("ticket", ""),
                                                       "notes": "", "updated_at": stamp})
    return {resource_id: tracker for resource_id, (_, tracker) in candidates.items()}


def suppression_expired(item: dict, today: date | None = None) -> bool:
    """The UTC date is the first day the exception is no longer active."""
    try:
        expires = date.fromisoformat(item.get("expires_on", ""))
    except (TypeError, ValueError):
        return False
    return expires <= (today or datetime.now(timezone.utc).date())


def is_suppressed(item: dict, today: date | None = None) -> bool:
    return item.get("state", "SUPPRESSED") == "SUPPRESSED" and not suppression_expired(item, today)
