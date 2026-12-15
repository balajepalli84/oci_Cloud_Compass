"""Fleet v1 reporting contract. Only aggregate counts leave the source tenancy."""
import hashlib
import json
import re
from collections import Counter
from datetime import date, datetime, timedelta, timezone

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
RUN = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{4}")
RULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
MAX_BYTES = 400_000


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False)


def digest(value):
    return hashlib.sha256(encode(value).encode()).hexdigest()


def now():
    return datetime.now(timezone.utc)


def cycle_for(run):
    return datetime.strptime(run[:8], "%Y%m%d").date().isoformat()


def job_key(job):
    return f"{job['region']}/{job['resource_type']}/{job['shard']}"


def capture(store, payload, summary, observations, new_keys):
    """Private, run-scoped terminal receipt. Finding keys are deduplicated locally."""
    run = payload["run_id"]
    observations = [row for row in observations if row.get("status") in ("OPEN", "NEW", "RESOLVED")]
    manual = store.get_json(f"runs/{run}/fleet-manual.json") or {}
    from .finding_state import is_suppressed
    items = []
    for row in observations:
        key = row["key"]
        state = "new" if key in new_keys else "open"
        override = manual.get(key)
        if row["status"] == "RESOLVED":
            state = "resolved"
        elif override and is_suppressed(override, date.fromisoformat(cycle_for(run))):
            state = "suppressed"
        elif override and override.get("state") == "RESOLVED" and summary["completed_at"][:19] <= override.get("at", "")[:19]:
            continue
        items.append([digest(key), row["rule_id"], state])
    incomplete = (summary["errors_total"] or summary.get("changes_error")
                  or any(k.endswith("_error") for k in summary.get("v3", {}))
                  or any(v.get("unassessed") for v in summary["rules"].values()))
    receipt = {"items": items, "evaluated": list(summary["rules"]), "incomplete": bool(incomplete),
               "attempt": payload.get("retry_429", 0)}
    path = f"runs/{run}/fleet-jobs/{job_key(payload)}"
    # A delayed first attempt cannot overwrite a recovered worker.
    for _ in range(6):
        raw, tag = store.get_with_etag(path)
        if raw and json.loads(raw)["attempt"] >= receipt["attempt"]:
            return
        if (store.put_if_match(path, encode(receipt), tag) if raw else store.put_new(path, encode(receipt))):
            return
    raise RuntimeError("Fleet worker receipt busy")


def assemble(store, run, tenancy, current):
    manifest = store.get_json(f"runs/{run}/manifest.json")
    if not manifest:
        return None
    plan = {job_key(job) for job in manifest["plan"]}
    prefix = f"runs/{run}/fleet-jobs/"
    aged = current - datetime.fromisoformat(manifest["started_at"]) >= timedelta(hours=12)
    received = {name[len(prefix):] for name in store.list(prefix)} & plan
    if received != plan:
        if not aged:
            return None
        return {"schema":1, "tenancy":tenancy, "run":run, "cycle":cycle_for(run),
                "planned":len(plan), "completed":len(received), "rules":[],
                "state":"Partial" if received else "Failed"}
    rows = {name[len(prefix):]: value for name, value in store.iter_json_objects(prefix)} if hasattr(store, "iter_json_objects") else {
        name[len(prefix):]: store.get_json(name) for name in store.list(prefix)}
    rows = {k: v for k, v in rows.items() if k in plan and v}
    bad = any(v["incomplete"] for v in rows.values()) or manifest.get("warnings") or manifest.get("plugin_errors")
    if (set(rows) != plan or bad) and not aged:
        return None
    state = "Complete" if plan and set(rows) == plan and not bad else ("Partial" if rows else "Failed")
    report = {"schema": 1, "tenancy": tenancy, "run": run, "cycle": cycle_for(run), "state": state,
              "planned": len(plan), "completed": len(rows), "rules": []}
    if state != "Complete":
        return report
    config = store.get_json(f"runs/{run}/config.json") or {}
    definitions = {r["id"]: r for r in config.get("rules", [])}
    counts = {}
    seen = set()
    for name in sorted(rows):
        row = rows[name]
        for rule in row["evaluated"]:
            counts.setdefault(rule, Counter())
        for key, rule, status in row["items"]:
            if key not in seen:
                seen.add(key)
                counts.setdefault(rule, Counter())[status] += 1
    for rid, c in sorted(counts.items()):
        rule = definitions[rid]
        report["rules"].append({"id": rid, "version": digest(rule)[:16], "severity": rule.get("severity", "MEDIUM"),
                                "open": c["open"] + c["new"], "new": c["new"],
                                "resolved": c["resolved"], "suppressed": c["suppressed"]})
    return report


def validate(report):
    fields = {"schema","tenancy","run","cycle","state","planned","completed","rules"}
    if not isinstance(report, dict) or set(report) != fields or type(report["schema"]) is not int or report["schema"] != 1:
        raise ValueError("Unsupported fleet report schema")
    if not isinstance(report["run"], str) or not RUN.fullmatch(report["run"]) or cycle_for(report["run"]) != report["cycle"]:
        raise ValueError("Invalid run or UTC cycle")
    if not isinstance(report["tenancy"], str) or not re.fullmatch(r"ocid1\.tenancy\.[a-z0-9.-]{1,180}", report["tenancy"]):
        raise ValueError("Invalid source tenancy")
    def count(v):
        return type(v) is int and 0 <= v <= 2**31-1
    planned, done, state = report["planned"], report["completed"], report["state"]
    if not all(map(count, (planned, done))) or done > planned or state not in ("Complete","Partial","Failed"):
        raise ValueError("Invalid scan coverage")
    if state == "Complete" and (not planned or done != planned):
        raise ValueError("Incomplete scan")
    rules = report["rules"]
    if not isinstance(rules, list) or len(rules) > 3000 or (state != "Complete" and rules):
        raise ValueError("Invalid rule breakdown")
    seen = set()
    for r in rules:
        if not isinstance(r, dict) or set(r) != {"id","version","severity","open","new","resolved","suppressed"}:
            raise ValueError("Invalid rule fields")
        if (not isinstance(r["id"], str) or not RULE.fullmatch(r["id"]) or r["id"] in seen or
                not isinstance(r["version"], str) or not re.fullmatch("[a-f0-9]{16}",r["version"]) or
                r["severity"] not in SEVERITIES or not all(count(r[k]) for k in ("open","new","resolved","suppressed")) or r["new"] > r["open"]):
            raise ValueError("Invalid rule counts or identity")
        seen.add(r["id"])
    if len(encode(report).encode()) > MAX_BYTES:
        raise ValueError("Fleet report exceeds the supported size")
