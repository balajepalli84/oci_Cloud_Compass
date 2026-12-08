"""Compute the per-finding history once when a scan writes its observations."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta


def _point_order(point):
    at, status, evidence, _ = point
    return (status != "NOT_CHECKED", at, bool(evidence), status)


def add_observation(state, observation):
    run, at = observation["run"], observation["at"]
    if not at:
        return
    state["key"] = observation["key"]
    meta = observation["meta"]
    old_meta = state.get("metadata") or {}
    if not old_meta or (meta.get("message") and (not old_meta.get("message") or run > state["metaRun"])):
        state["metadata"], state["metaRun"] = meta, run
    first = observation.get("first") or at
    state["firstSeen"] = min(first, state.get("firstSeen") or first)
    status = observation.get("status") or ("RESOLVED" if observation["resolved"] else "OPEN")
    evidence = observation["source"] if observation["has_evidence"] else None
    point = [at, status, evidence, meta.get("state")]
    points = state.setdefault("points", {})
    # The scanner can retry a run. Use the same point even if it was written twice.
    key = run or at
    prior = points.get(key)
    if prior is None or _point_order(point) > _point_order(prior):
        points[key] = point
    if observation.get("checked_at") and points[key] == point:
        state.setdefault("checkTimes", {})[key] = at


def merge_states(current, incoming):
    if not current:
        return incoming
    old_meta, new_meta = current["metadata"], incoming["metadata"]
    if new_meta.get("message") and (not old_meta.get("message") or incoming["metaRun"] > current["metaRun"]):
        current["metadata"], current["metaRun"] = new_meta, incoming["metaRun"]
    current["firstSeen"] = min(current["firstSeen"], incoming["firstSeen"])
    for run, point in incoming["points"].items():
        prior = current["points"].get(run)
        if prior is None or _point_order(point) > _point_order(prior):
            current["points"][run] = point
        if incoming.get("checkTimes", {}).get(run) == point[0] and current["points"][run] == point:
            current.setdefault("checkTimes", {})[run] = point[0]
    return current


def summarize(history, ttl):
    points = history["points"]
    latest = max(at for at, *_ in points.values())
    if ttl:
        cutoff = (date.fromisoformat(latest[:10]) - timedelta(days=ttl - 1)).isoformat()
        history["points"] = points = {key: point for key, point in points.items() if point[0][:10] >= cutoff}
        if "checkTimes" in history:
            history["checkTimes"] = {run: at for run, at in history["checkTimes"].items() if run in points and at == points[run][0]}
    segments = []
    from .db.keys import to_ms
    ordered = sorted(points.items(), key=lambda pair: (to_ms(pair[1][0]), pair[0]))
    for run, (at, status, evidence, _) in ordered:
        if segments and segments[-1]["status"] == status:
            segments[-1].update(to=at, last_run=run, runs=segments[-1]["runs"] + 1)
        else:
            segments.append({"from": at, "to": at, "first_run": run, "last_run": run,
                             "status": status, "runs": 1, "source": evidence})
    at, status, _, state = ordered[-1][1]
    return {"key": history["key"], "metadata": history["metadata"], "firstSeen": history["firstSeen"],
            "lastSeen": at, "resolvedAt": at if status == "RESOLVED" else None,
            "status": status, "state": state, "segments": segments}


def batch_states(source, rows):
    from .viewer import _finding_observation
    states = {}
    for row in rows:
        if isinstance(row, dict) and row.get("key"):
            add_observation(states.setdefault(row["key"], {}), _finding_observation(row, source))
    return {key: state for key, state in states.items() if state.get("points")}


def record_batch(store, source, rows):
    states = batch_states(source, rows)
    with ThreadPoolExecutor(max_workers=6) as pool:
        for _ in pool.map(store.merge_finding, states.values()):
            pass
