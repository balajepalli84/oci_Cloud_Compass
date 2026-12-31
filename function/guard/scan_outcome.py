"""Public scan outcome contains no rule contents or exception details."""
import hashlib
import json
import logging
from datetime import datetime, timezone

KEY = "status/scan-outcome.json"
log = logging.getLogger(__name__)


def artifact_hash(value):
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


def record(svc, payload, failure=None):
    request = payload if isinstance(payload, dict) else {}
    if request.get("recover_429") or request.get("advisory_refresh"):
        return
    partial = bool(request.get("only_rule") or request.get("only_watch"))
    if partial and not failure:
        return
    outcome = {"at": datetime.now(timezone.utc).isoformat(), "failure": failure}
    try:
        svc.store.put_json(KEY, outcome)
    except Exception:
        log.exception("Could not persist scan outcome")


def finish(svc, payload, result):
    if not isinstance(result, dict):
        return
    state = result.get("status")
    if state in ("error", "invalid_config"):
        details = result.get("errors") or [result.get("error") or "Unknown scan error"]
        reason = "validation" if state == "invalid_config" else "startup"
        record(svc, payload, reason)
        raise ScanRejected(f"{state}: {str(details[0])[:400]}")
    if state == "dispatched" and result.get("failed_dispatch"):
        record(svc, payload, "dispatch")
    elif state in ("dispatching", "dispatched") and not (payload or {}).get("dispatch_page"):
        record(svc, payload)


class ScanRejected(RuntimeError):
    """Configuration or startup failure returned by the orchestrator."""
