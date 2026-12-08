"""Discover FOCUS reports directly in Oracle's home-region billing bucket."""
import time
from datetime import UTC, datetime, timedelta

if __package__:
    from .finops import REPORT
else:
    from finops import REPORT


def first_key(day):
    return "FOCUS Reports/" + day.strftime("%Y/%m/%d") + "/"


def poll(store, bucket, read_cursor, save_cursor, load_report, *, namespace, probe=False,
         today=None, clock=time.monotonic):
    today = today or datetime.now(UTC).date()
    recent = first_key(today - timedelta(days=2))
    if probe:
        # Test both permissions under the Function identity, without writing charges.
        objects = store.list_objects(namespace, bucket, prefix="FOCUS Reports/",
                                     start=recent, limit=1).data.objects
        result = {"list": True, "get": False}
        if objects:
            with store.get_object(namespace, bucket, objects[0].name, range="bytes=0-1").data as body:
                result["get"] = body.raw.read(2) == b"\x1f\x8b"
        return result

    cursor = read_cursor() or {"floor": first_key(today - timedelta(days=7))}
    result = {"loaded": 0, "alreadyProcessed": 0}
    # Give recent arrivals priority while reserving time for missed and late files.
    started = clock()
    for lane, floor, deadline in (("recent", recent, started + 80),
                                  ("catchup", cursor["floor"], started + 170)):
        initial = first_key(today) if lane == "recent" else floor
        start = max(cursor.get(lane) or initial, floor)
        while clock() < deadline:
            page = store.list_objects(namespace, bucket, prefix="FOCUS Reports/",
                                      start=start, limit=100).data
            for item in page.objects:
                if clock() >= deadline:
                    cursor[lane] = item.name
                    save_cursor(cursor)
                    break
                if REPORT.fullmatch(item.name):
                    outcome = load_report(namespace, bucket, item.name)
                    result["alreadyProcessed" if outcome.get("alreadyProcessed") else "loaded"] += 1
                    if outcome.get("status") == "loaded":
                        result["lastLoadedReport"] = item.name
            else:
                start = page.next_start_with
                cursor[lane] = start or floor
                save_cursor(cursor)
                if start:
                    continue
            break
    return result
