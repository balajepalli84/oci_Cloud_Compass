"""Detect large launches and bursts of distinct compute instances from successful Audit records."""
import hashlib
import json
import math
import time

from .changes import parse_ts

WINDOW = 600
THRESHOLD = 5


def size_evidence(after, details):
    cfg = after.get("shapeConfig") or {}
    if not isinstance(cfg, dict):
        cfg = {}
    shape = after.get("shape") or details.get("shape")
    evidence = []
    large = isinstance(shape, str) and shape.upper().startswith(("VM.GPU.", "BM.GPU."))
    if isinstance(shape, str):
        evidence.append(f"Shape: {shape[:120]}")
    for field, name, threshold in (("ocpus", "OCPUs", 32), ("memoryInGBs", "Memory (GiB)", 512),
                                   ("gpus", "GPUs", 1)):
        value = cfg.get(field, details.get(field))
        try:
            number = float(value)
        except (TypeError, ValueError, OverflowError):
            continue
        if not isinstance(value, bool) and math.isfinite(number) and number >= 0:
            evidence.append(f"{name}: {number:g}")
            large |= number >= threshold
    return evidence if large else []


def burst_windows(store, event):
    """Overlapping windows preserve ten-minute spans across UTC bucket boundaries."""
    actor = (event.get("actor") or {}).get("principal_id")
    scope = [event.get("region"), event.get("compartment_id"), actor]
    if not all(isinstance(v, str) and v for v in scope):
        return
    group = hashlib.sha256(json.dumps(scope).encode()).hexdigest()
    stamp = parse_ts(event["event_time"]).timestamp()
    slot = int(stamp // WINDOW)
    point = [stamp, event["resource_id"], event["event_id"], event["event_time"]]
    for ending in (slot, slot + 1):
        key = f"compute-launch-windows/{group}/{ending}.json"
        for attempt in range(10):
            raw, etag = store.get_with_etag(key)
            state = json.loads(raw) if raw else {"points":[]}
            if "match" in state:
                yield key, state["match"]
                break
            points = {p[1]:p for p in state["points"]}
            if point[1] in points:
                break
            points[point[1]] = point
            ordered = sorted(points.values())
            boundary = ending * WINDOW
            # Only the four latest points before the boundary can be needed for a match ending in this slot.
            kept = [p for p in ordered if p[0] < boundary][-(THRESHOLD-1):] + [p for p in ordered if p[0] >= boundary]
            match = next((kept[i-THRESHOLD+1:i+1] for i in range(THRESHOLD-1,len(kept))
                          if kept[i][0] >= boundary and kept[i][0]-kept[i-THRESHOLD+1][0] <= WINDOW), None)
            data = json.dumps({"match":match} if match else {"points":kept})
            saved = store.put_if_match(key,data,etag) if raw else store.put_new(key,data)
            if saved:
                if match:
                    yield key, match
                break
            time.sleep(min(0.005 * 2**attempt, 0.15))
        else:
            raise TimeoutError("Concurrent compute launch updates need a batch retry")
