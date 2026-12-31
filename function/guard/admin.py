"""Admin API (FN_ROLE=admin): view, validate, edit and roll back rules.json in the config bucket.

Reached only through an API Gateway deployment that runs the OpenID Connect login itself (Identity Domain
sign-in, client secret in Vault, session cookie). Which users may sign in is decided in the Identity Domain
(only the group assigned to the application can). The gateway passes the signed-in user in the X-Admin-User
header, which this module records with every save. It never executes code: custom Python plugins are
added by redeploying the code archive, the admin screen only lists them and references them by name.

Routes (all under /api/admin):
    GET  rules      the document, its etag, and the catalog (resource types, attributes, plugins, operators)
    POST validate   {"doc": {...}}  ->  {"ok": bool, "errors": [...]}
    PUT  rules      {"doc": {...}, "etag": "..."}  validates, then saves only if nobody saved in between
    GET  audit      the audit trail: who saved the rules, when, and what changed (WORM bucket)
    GET  whoami     who the gateway says is signed in (shown in the screen to help with first-time setup)
"""
from __future__ import annotations

import json
import re
import logging
import base64
import hashlib
import inspect
import io
import zipfile
import os
import secrets
from itertools import count
from time import monotonic_ns, perf_counter
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timezone
from urllib.parse import parse_qs, parse_qsl, urlparse, unquote

from .admin_identity import identity, identity_email
from .config_diff import _diff, _items, _short
from . import collectors  # noqa: F401  (registers every resource type)
from .collectors.base import REGISTRY
from . import custom
from .finding_state import RESOURCE_TRACKERS, SUPPRESSIONS, legacy_trackers
from . import plugins as plugins_mod
from .conditions import ALL_OPS
from .plugin_api import RESOURCE_CHECKS, SCAN_CHECKS, all_plugins
from .plugins import load_all
from .ruleset import RuleSet, all_tracked, validate

log = logging.getLogger("guard.admin")
_audit_sequence = count()
MAX_DOC_BYTES = 1_000_000
SEVERITIES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

# Fields of one list entry, so the change-alert form can offer exact things to match on.
ENTRY_FIELDS = {
    "ingress_rules": ["source", "source_type", "protocol", "port_min", "port_max", "is_stateless", "description"],
    "egress_rules": ["destination", "protocol", "port_min", "port_max"],
    "listeners": ["name", "protocol", "port", "ssl_enabled"],
}
_LISTY_KEYS = ("_ids", "_names", "_ips", "statements", "_blocks", "_ports")
_LISTY_DESC = ("list", "attached", "acl entries", "names of", "groups the", "e.g. ['")


def _is_list(key: str, desc: str) -> bool:
    return key in ENTRY_FIELDS or key.endswith(_LISTY_KEYS) or desc.lower().startswith(_LISTY_DESC)


def _change_settings(attrs: dict) -> list[dict]:
    """What can change on a resource, as the change-alert form shows it."""
    out = []
    for k, d in attrs.items():
        if _is_list(k, d):
            out.append({"path": f"{k}[]", "kind": "list", "label": k, "description": d, "fields": ENTRY_FIELDS.get(k, [])})
        else:
            out.append({"path": k, "kind": "value", "label": k, "description": d, "fields": []})
    return out


def _busy(svc) -> dict | None:
    """A 409 body when a run is still going (a second one would only compete for function starts)."""
    from . import status as _status
    run = _status.active_run(svc)
    if not run:
        return None
    return {"error": f"A run is already in progress (started {run['started_at']}, {run['finished']} of {run['workers']} jobs done). "
                     f"Run now is available again when it finishes, or by {run['ends_by']} at the latest.", "run_active": run}


def _j(status: int, obj) -> tuple[int, str, str]:
    # The API gateway replaces the body of any 5xx from a function with its own "502 Bad Gateway", which hides the reason.
    # A failed OCI call is reported as 424 (failed dependency) so the message reaches the screen.
    return (424 if status >= 500 else status), "application/json", json.dumps(obj, default=str)


def _why(e: Exception) -> str:
    """Return a support reference without disclosing exception text, endpoints or payloads."""
    code, status = getattr(e, "code", None), getattr(e, "status", None)
    text = "Request failed. Check the Function logs."
    request_id = getattr(e, "request_id", None)
    if isinstance(request_id, str) and re.fullmatch(r"[a-zA-Z0-9./_-]{1,200}", request_id):
        text += f" OCI request ID {request_id}."
    if status in (401, 403, 404) or (code and "NotAuthorized" in str(code)):
        text += (" (the Admin function is not allowed to do this. Check that the stack was applied with custom_policy_management = true, "
                 "that the compartment is right, and that the policy statements are valid.)")
    return text


def _audit_alert(svc, route, payload, user, headers):
    from . import audit_alerts
    if not isinstance(payload, dict):
        return _j(400, {"error": "Enter an Audit event name."})
    try:
        if route == "audit-event-preview":
            return _j(200, audit_alerts.preview(svc, payload))
        name = str(payload.get("event_name") or "").strip()
        kind = str(payload.get("event_type") or "")
        severity = payload.get("severity", "MEDIUM")
        title = str(payload.get("name") or "").strip()
        if not audit_alerts.EVENT_NAME.fullmatch(name) or not audit_alerts.EVENT_TYPE.fullmatch(kind):
            return _j(422, {"error": "Choose an event type found in the Audit preview."})
        if severity not in SEVERITIES or len(title) > 120:
            return _j(422, {"error": "Choose a severity and keep the alert name under 121 characters."})
        old, etag = _read(svc)
        if not old or not etag:
            return _j(404, {"error": "The saved rules file was not found."})
        doc = json.loads(json.dumps(old))
        tracking = doc.setdefault("change_tracking", {"enabled": True})
        watches = tracking.setdefault("watch", [])
        for watch in watches:
            existing_name = watch.get("audit_event_name") or ""
            if existing_name.lower() == name.lower() and watch.get("audit_events") == [kind]:
                audit_alerts.ensure_delivery(svc, existing_name)
                return _j(200, {"id": watch["id"], "already_exists": True})
        validated = audit_alerts.preview(svc, payload, selected_type=kind)
        name = validated.get("validated_name")
        if not name:
            return _j(422, {"error": "No successful match could be confirmed in a monitored region in the last hour. Run Preview again."})
        title = title or f"Audit event {name}"
        used = {w["id"] for w in watches}
        number = 1
        while f"AUD-{number:03}" in used:
            number += 1
        alert_id = f"AUD-{number:03}"
        watches.append({"id": alert_id, "name": title, "severity": severity,
                        "audit_event_name": name, "audit_events": [kind],
                        **{key: payload[key] for key in ("categories", "preventive_control") if payload.get(key)}})
        errors = check(doc)
        if errors:
            return _j(422, {"errors": errors})
        body = json.dumps(doc, indent=2) + "\n"
        if len(body.encode()) > MAX_DOC_BYTES:
            return _j(413, {"error": "The updated rules file is too large."})
        audit_alerts.ensure_delivery(svc, name)
        if not svc.config_store.put_if_match(svc.config_object, body, etag):
            return _j(409, {"error": "Someone changed the rules while this alert was being added. The connector may already include the event. Retry Add alert to save it."})
        audited = _log(svc, user, "add Audit event alert", old, doc, etag, headers,
                       extra={"alert_id": alert_id, "event_name": name, "event_type": kind})
        return _j(201, {"id": alert_id, "audited": audited})
    except audit_alerts.AuditAlertError as e:
        return _j(e.status, {"error": str(e)})
    except Exception as e:  # noqa: BLE001
        log.exception("Audit alert request failed")
        if getattr(e, "status", None) in (409, 412):
            return _j(409, {"error": "The connector changed. Retry the request."})
        detail = _why(e)
        return _j(424, {"error": f"Could not complete the Audit alert request. Check Admin's Audit and Connector Hub permissions. {detail}"})


def _event_types() -> tuple:
    """Resource types that are captured as they change (Audit log -> event function), so alerts on them are Events."""
    from .events import HANDLED_TYPES
    return HANDLED_TYPES


def event_capture() -> dict:
    """For each resource type captured as it changes: the Audit event names that trigger a check. This is the table the
    event function uses to decide which resource an Audit entry is about, shown on the Events screen."""
    from .events import LABELS, SPECS, event_triggers
    trig = {t["operation"]: t for t in event_triggers()}
    out: dict = {}
    for sp in SPECS:
        if sp.kind == "refresh":
            continue
        e = out.setdefault(sp.rtype, {"service": sp.services[0], "events": []})
        for op in sorted(sp.ops):
            if not any(x["op"] == op for x in e["events"]):
                t = trig.get(op, {})
                e["events"].append({"op": op, "label": LABELS.get(op, op), "via": t.get("via"),
                                    "event_type": t.get("event_type"), "audit_event_name": t.get("audit_event_name")})
    return out


def is_event_watch(w: dict) -> bool:
    types = w.get("resource_types") or []
    return bool(w.get("audit_events")) or (bool(types) and all(t in _event_types() for t in types))


MAX_DOWNLOAD = 4 * 1024 * 1024                                            # base64 grows it by a third; Functions allows 6 MB
_FN_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))     # the folder that holds func.py


def _add_file(z: zipfile.ZipFile, path: str, arcname: str) -> None:
    """Add a file with its real modification time, clamped to what the zip format can hold. Files unpacked from a
    deployment package can carry a 1970 timestamp, which ZipFile.write refuses (it needs 1980 or later)."""
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        mtime = 0
    t = datetime.fromtimestamp(max(mtime, 315532800), timezone.utc)        # 1980-01-01
    info = zipfile.ZipInfo(arcname.replace(os.sep, "/"), date_time=(t.year, t.month, t.day, t.hour, t.minute, t.second))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    with open(path, "rb") as f:
        z.writestr(info, f.read())


def _custom_entry(svc, name: str):
    store = getattr(svc, "custom_store", None)
    if svc is None or store is None:
        return None
    try:
        doc, _ = _read(svc)
    except Exception:  # noqa: BLE001
        return None
    return next((c for c in (doc or {}).get("custom_checks") or [] if c.get("name") == name), None)


def code_download(plugin: str = "", svc=None) -> tuple[int, str, str]:
    """The code running in this function, as a download. No name: the whole code archive (every function shares
    one). A plugin name: just that function's .py file."""
    if plugin:
        entry = _custom_entry(svc, plugin)
        if entry is not None:                                   # a customer check: the exact authorized file from the custom bucket
            raw = svc.custom_store.get(entry["file"])
            if raw is None:
                return _j(404, {"error": f"{entry['file']} is not in the custom bucket."})
            data = raw if isinstance(raw, bytes) else str(raw).encode()
            return _j(200, {"filename": entry["file"], "mime": "text/x-python", "size": len(data), "base64": base64.b64encode(data).decode()})
        load_all()
        spec = all_plugins().get(plugin)
        path = inspect.getsourcefile(spec.fn) if spec else None
        if not path or not os.path.isfile(path):
            return _j(404, {"error": f"no function named {plugin!r}"})
        with open(path, "rb") as f:
            data = f.read()
        return _j(200, {"filename": os.path.basename(path), "mime": "text/x-python", "size": len(data),
                        "base64": base64.b64encode(data).decode()})
    buf = io.BytesIO()
    try:
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            # Only this project's own code. The function's folder can also hold vendored libraries (tens of MB), which would
            # exceed the response size limit and are not what anyone needs to review.
            for top in ("func.py", "requirements.txt", "guard", "plugins"):
                full_top = os.path.join(_FN_DIR, top)
                if os.path.isfile(full_top):
                    _add_file(z, full_top, top)
                    continue
                for root, dirs, files in os.walk(full_top):
                    dirs[:] = sorted(d for d in dirs if d != "__pycache__")
                    for fn in sorted(files):
                        if not fn.endswith((".pyc", ".pyo")):
                            full = os.path.join(root, fn)
                            _add_file(z, full, os.path.relpath(full, _FN_DIR))
    except Exception as e:  # noqa: BLE001
        log.exception("code download failed")
        return _j(500, {"error": f"could not build the code archive: {_why(e)}"})
    data = buf.getvalue()
    if len(data) > MAX_DOWNLOAD:
        return _j(413, {"error": f"the code archive is {len(data) // 1024} KB, more than the {MAX_DOWNLOAD // 1024} KB a function can return. Download dist/scanner-*.zip from your build instead."})
    return _j(200, {"filename": "oci-config-guard-function-code.zip", "mime": "application/zip", "size": len(data),
                    "base64": base64.b64encode(data).decode()})


def catalog() -> dict:
    load_all()
    types = [{"type": t, "description": getattr(cls, "description", "") or "",
              "attributes": dict(getattr(cls, "attributes", {}) or {}),
              "change_settings": _change_settings(dict(getattr(cls, "attributes", {}) or {}))}
             for t, cls in sorted(REGISTRY.items())]
    plugins = [{"name": n, "kind": p.kind, "description": p.description,
                "resource_types": list(getattr(p, "resource_types", ()) or []),
                "scope": getattr(p, "scope", None), "settings_schema": p.settings_schema}
               for n, p in sorted(all_plugins().items())]
    return {"resource_types": types, "plugins": plugins, "operators": sorted(ALL_OPS), "severities": SEVERITIES,
            "tracked_default": list(all_tracked()),
            "event_types": list(_event_types()),
            "event_capture": event_capture(),
            "plugin_load_errors": {os.path.basename(k): v for k, v in plugins_mod.LOAD_ERRORS.items()},
            "common_attributes": {"id": "resource OCID", "name": "display name", "region": "region name",
                                  "compartment_path": "e.g. /prod/web (root is /)", "lifecycle_state": "OCI state",
                                  "time_created": "ISO-8601 time", "freeform_tags": "map, e.g. freeform_tags.Owner",
                                  "defined_tags": "map, e.g. defined_tags.Operations.CostCenter"}}


def check(doc) -> list[str]:
    if not isinstance(doc, dict):
        return ["the rules document must be a JSON object"]
    load_all()
    bad = custom.sync_custom(doc)
    return bad or validate(doc, known_types=set(REGISTRY), known_plugins=all_plugins())


def _custom_change(svc, user: str, payload: dict, headers) -> tuple[int, str, str]:
    """Authorize a custom check. The only thing written is rules.json (the entry that pins the file's hash)."""
    store = getattr(svc, "custom_store", None)
    if store is None:
        return _j(501, {"error": "Custom checks are not set up on this deployment (re-apply the stack)."})
    doc, etag = _read(svc)
    if doc is None or not etag:
        return _j(404, {"error": "There are no saved rules to add the check to."})
    old = json.loads(json.dumps(doc))
    action = payload.get("action")
    checks = [c for c in doc.get("custom_checks") or [] if isinstance(c, dict)]
    if action == "upload":
        return _custom_upload(svc, user, payload, headers, doc, etag, old, checks, store)
    if action == "settings":
        name = str(payload.get("name") or "")
        cur = next((c for c in checks if c.get("name") == name), None)
        if cur is None:
            return _j(404, {"error": f"{name!r} is not an authorized check."})
        new = payload.get("settings")
        if not isinstance(new, dict):
            return _j(422, {"ok": False, "errors": ["settings must be a JSON object"]})
        cur = {**cur, "settings": new}
        if not new:
            cur.pop("settings")
        checks = [cur if c.get("name") == name else c for c in checks]
        what = f"changed the input (ctx.settings) of {name}"
    elif action in ("approve", "reject"):
        proposal = next((item for item in doc.get("pending_custom_checks", [])
                         if item["file"] == payload.get("file") and item["sha256"] == payload.get("sha256")), None)
        if not proposal:
            return _j(409, {"error": "Reload the pending submissions and review the current file."})
        if action == "reject":
            doc["pending_custom_checks"] = [p for p in doc["pending_custom_checks"] if p != proposal]
            if not svc.config_store.put_if_match(svc.config_object, json.dumps(doc), etag):
                return _j(409, {"error": "Reload the pending submissions and try again."})
            audited = _log(svc, user, "custom check rejected", old, doc, etag, headers, extra={"file": proposal["file"]})
            return _j(200, {"ok": True, "audited": audited})
        if user == proposal["submitted_by"]:
            return _j(403, {"error": "A different administrator must approve this submission."})
        raw = store.get(proposal["file"])
        if raw is None or custom.sha256_of(raw) != proposal["sha256"]:
            return _j(409, {"error": "The submitted file has changed. Submit it again for review."})
        request = {**proposal["request"], "code": raw.decode("utf-8")}
        return _custom_upload(svc, user, request, headers, doc, etag, old, checks, store, proposal)
    else:
        return _j(400, {"error": "action must be 'approve', 'upload' or 'settings'"})
    doc["custom_checks"] = checks
    errs = check(doc)
    if errs:
        return _j(422, {"ok": False, "errors": errs})
    if not svc.config_store.put_if_match(svc.config_object, json.dumps(doc, indent=2) + "\n", etag):
        return _j(409, {"error": "someone else saved a newer version. Reload and try again."})
    audited = _log(svc, user, f"custom check {action}", old, doc, etag, headers, extra={"custom_check": what})
    return _j(200, {"ok": True, "audited": audited, "note": f"You {what}." + ("" if action == "settings" else " Add a rule that uses it under Function rules.")})


def _custom_upload(svc, user, payload, headers, doc, etag, old, checks, store, proposal=None):
    """Stage a submission or activate its reviewed version after independent approval."""
    name = str(payload.get("name") or "").strip()
    code = payload.get("code")
    if not custom.NAME_RE.match(name):
        return _j(422, {"ok": False, "errors": ["name must be 2-41 characters: a-z, 0-9 and _, starting with a letter"]})
    if not isinstance(code, str):
        return _j(422, {"ok": False, "errors": ["no code was sent"]})
    from .custom_upload import prepare
    code, errs, scope = prepare(name, code)
    root = getattr(getattr(svc, "ctx", None), "tenancy_id", "") or ""
    has_policy_key = "policy" in payload
    policy = payload.get("policy") or {}
    statements = [str(x).strip() for x in policy.get("statements") or [] if str(x).strip()]
    policy = {"compartment_id": str(policy.get("compartment_id") or ""), "statements": statements}
    errs += custom.policy_errors(policy, root)
    pm = getattr(svc, "policy_manager", None)
    if statements and pm is None:
        errs.append("saving policies is not enabled on this deployment (custom_policy_management in Terraform); remove the statements or ask your administrator")
    if errs:
        return _j(422, {"ok": False, "errors": errs})
    raw = code.encode()
    file = proposal["file"] if proposal else custom.versioned_name(name, raw)
    sha = custom.sha256_of(raw)
    previous = next((c for c in checks if c.get("name") == name), None)
    new_rule = payload.get("rule")
    if "rule" in payload:
        if not isinstance(new_rule, dict):
            return _j(422, {"ok": False, "errors": ["Rule details must be a JSON object."]})
        if previous:
            return _j(409, {"error": f"A function named {name!r} already exists. Choose a new name."})
        new_rule = {**new_rule, "plugin": name}
        doc["rules"] = [*(doc.get("rules") or []), new_rule]
    new_settings = payload.get("settings")
    if new_settings is not None and not isinstance(new_settings, dict):
        return _j(422, {"ok": False, "errors": ["settings must be a JSON object"]})
    entry = {"name": name, "file": file, "sha256": sha, "scope": scope,
             "sharded": bool(payload.get("sharded", True)), "description": str(payload.get("description") or "")[:300],
             "approved_by": user, "approved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "uploaded": True}
    settings = new_settings if new_settings is not None else (previous or {}).get("settings")
    if settings:
        entry["settings"] = settings
    doc["custom_checks"] = [c for c in checks if c.get("name") != name] + [entry]
    errs = check(doc)
    if errs:
        return _j(422, {"ok": False, "errors": errs})
    pending = list(old.get("pending_custom_checks") or [])
    if not proposal:
        if len(pending) >= 64:
            return _j(409, {"error": "Review the pending submissions before uploading another check."})
        if not store.put_new(file, raw, "text/x-python"):
            return _j(409, {"error": "This version already exists. Reload the submissions."})
        request = {k: payload[k] for k in ("name", "rule", "settings", "description", "sharded", "policy") if k in payload}
        pending.append({"file": file, "sha256": sha, "submitted_by": user, "request": request})
        staged = {**old, "pending_custom_checks": pending}
        if not svc.config_store.put_if_match(svc.config_object, json.dumps(staged), etag):
            return _j(409, {"error": "The rules changed. Reload and submit again."})
        audited = _log(svc, user, "custom check submitted", old, staged, etag, headers, extra={"file": file, "sha256": sha})
        return _j(202, {"ok": True, "pending": True, "file": file, "sha256": sha, "audited": audited})
    doc["pending_custom_checks"] = [p for p in pending if p["file"] != file]
    entry["submitted_by"] = proposal["submitted_by"]
    pol_note = ""
    old_pol = (previous or {}).get("policy") or {}
    if has_policy_key and statements:
        try:
            res = pm.apply(name, policy["compartment_id"], statements)
        except Exception as e:  # noqa: BLE001
            log.exception("could not save the policy for %s", name)
            return _j(422, {"ok": False, "errors": [f"The file was saved as {file} but its policy could not be created, so nothing was authorized. {_why(e)} "
                                                    "Fix this and upload again."]})
        entry["policy"] = {**policy, "policy_id": res.get("id")}
        pol_note = (f" Policy {res.get('name')} {'created' if res.get('created') else 'updated'}; the check can now: "
                    + "; ".join(statements) + ".")
        if old_pol.get("compartment_id") and old_pol["compartment_id"] != policy["compartment_id"] and pm is not None:
            try:
                pm.remove(name, old_pol["compartment_id"])
            except Exception:  # noqa: BLE001
                log.warning("could not remove the policy in the previous compartment", exc_info=True)
    elif has_policy_key and not statements and old_pol.get("statements") and pm is not None:
        try:
            pm.remove(name, old_pol.get("compartment_id"))
            pol_note = " The old policy was removed."
        except Exception:  # noqa: BLE001
            log.warning("could not remove the old policy", exc_info=True)
    elif old_pol:
        entry["policy"] = old_pol                                   # not mentioned: keep what was saved before
    if not svc.config_store.put_if_match(svc.config_object, json.dumps(doc, indent=2) + "\n", etag):
        return _j(409, {"error": "someone else saved a newer version. Reload and try again (the file was already stored as " + file + ")."})
    what = f"uploaded and authorized {name} ({file}, sha256 {sha[:12]}â€¦)"
    rule_id = new_rule.get("id") if new_rule is not None else None
    extra = {"custom_check": what, **({"rule_id": rule_id} if rule_id else {})}
    audited = _log(svc, user, "custom check upload", old, doc, etag, headers, extra=extra)
    note = f"Created rule {rule_id} using {name}.{pol_note}" if rule_id else (
        f"Stored {file} and authorized it.{pol_note} Add a rule that uses {name} under Function rules."
    )
    return _j(200, {"ok": True, "audited": audited, "file": file, "sha256": sha, "rule_id": rule_id, "note": note})


def _headers(headers: dict | None) -> dict:
    return {str(k).lower(): (v[0] if isinstance(v, list) and v else v) for k, v in (headers or {}).items()}


def _log(svc, user: str, action: str, old: dict | None, new: dict, etag: str | None, headers: dict | None = None,
         extra: dict | None = None) -> bool:
    """One immutable record per save in the audit bucket (WORM): who, when, from where, and exactly what changed.
    Returns False if the record could not be written, so the screen can say so instead of hiding it."""
    if any(key in doc for doc in (old or {}, new or {}) for key in ("rules", "suppressions")):
        from .viewer import refresh_overview_charts
        try:
            refresh_overview_charts(svc)
        except Exception:
            log.exception("Could not refresh Overview charts after %s", action)
    store = getattr(svc, "audit_store", None) or svc.history_store
    if store is None:
        return False
    now = datetime.now(timezone.utc)
    h = _headers(headers)
    ip = str(h.get("x-forwarded-for") or h.get("x-real-ip") or h.get("fn-http-h-x-forwarded-for") or "").split(",")[0].strip()
    rec = {"schema_version": 1, "id": f"{now:%Y%m%dT%H%M%S%f}-{monotonic_ns():016x}-{next(_audit_sequence):016x}-{secrets.token_hex(3)}", "at": now.isoformat(), "by": user,
           "action": action, "object": svc.config_object, "previous_etag": etag,
           "source_ip": ip or None, "user_agent": str(h.get("user-agent") or h.get("fn-http-h-user-agent") or "")[:200] or None,
           "rules_sha256": hashlib.sha256(json.dumps(new, sort_keys=True).encode()).hexdigest(),
           "changes": _diff(old, new), **(extra or {})}
    name = f"audit/{now:%Y/%m/%d}/{rec['id']}.json"
    try:
        return bool(store.put_new(name, json.dumps(rec, default=str)))
    except Exception:  # noqa: BLE001
        log.exception("could not write the audit record")
        return False


def _audit_list(svc, limit: int, actor: str = "") -> dict:
    store = getattr(svc, "audit_store", None)
    worm = getattr(svc, "table_audit_store", None)
    if store is None:
        return {"enabled": False, "records": [], "note": "No audit bucket is configured (set enable_admin_audit in Terraform)."}
    names = sorted((n for n in store.list("audit/") if n.endswith(".json")), reverse=True)
    with ThreadPoolExecutor(max_workers=8) as ex:
        recs = [r for r in ex.map(store.get_json, names if actor else names[:limit]) if isinstance(r, dict)]
        if actor:
            recs = [r for r in recs if str(r.get("by", "")).strip().casefold() == actor.casefold()]
        total = len(recs) if actor else len(names)
        if worm:
            from .table_audit import actor_prefix
            archived = sorted((n for n in worm.list(actor_prefix(actor)) if n.endswith(".json")),
                              key=lambda path: path.rsplit("/", 1)[-1], reverse=True)
            total += len(archived)
            recs.extend(r for r in ex.map(worm.get_json, archived[:limit]) if isinstance(r, dict))
    return {"enabled": True, "bucket": getattr(store, "bucket", ""), "table_audit_bucket": getattr(worm, "bucket", ""),
            "total": total, "records": sorted(recs, key=lambda rec: rec.get("at", ""), reverse=True)[:limit]}


def _read(svc):
    raw, etag = svc.config_store.get_with_etag(svc.config_object)
    from .pa_catalog import normalize
    return (normalize(json.loads(raw)) if raw else None), etag


def read_suppressions(svc):
    raw, etag = svc.config_store.get_with_etag(SUPPRESSIONS)
    try:
        items = (json.loads(raw) if raw else {}).get("items", {})
    except ValueError:
        items = {}
    return items, etag


def _write_suppressions(svc, items: dict, etag) -> bool:
    body = json.dumps({"version": 1, "items": items}, indent=1)
    if etag is None:
        return bool(svc.config_store.put_new(SUPPRESSIONS, body))
    return bool(svc.config_store.put_if_match(SUPPRESSIONS, body, etag))


def _as_doc(items: dict) -> dict:
    return {"suppressions": [{"key": k, **v} for k, v in sorted(items.items())]}


def _resource_trackers(svc, method, payload, user, headers):
    raw, etag = svc.config_store.get_with_etag(RESOURCE_TRACKERS)
    saved = json.loads(raw).get("items", {}) if raw else {}
    legacy = legacy_trackers(read_suppressions(svc)[0])
    if method == "GET":
        return _j(200, {"items": {**legacy, **saved}})
    if not isinstance(payload, dict):
        return _j(400, {"error": "Enter a resource and tracker details."})
    resource_id = payload.get("resource_id")
    owner, ticket, notes = (payload.get(key, "") for key in ("owner", "ticket", "notes"))
    if not isinstance(resource_id, str) or not resource_id.strip() or len(resource_id) > 600 or any(ord(c) < 32 for c in resource_id):
        return _j(400, {"error": "A resource ID is required."})
    if not all(isinstance(value, str) for value in (owner, ticket, notes)):
        return _j(400, {"error": "Enter tracker, ticket, and notes as text."})
    owner, ticket = owner.strip(), ticket.strip()
    notes = notes.replace("\r\n", "\n").replace("\r", "\n").strip()
    if len(owner) > 160 or len(ticket) > 500 or len(notes) > 1000 or any(ord(c) < 32 for c in owner + ticket) or any(
            ord(c) < 32 and c not in "\n\t" for c in notes):
        return _j(400, {"error": "Use up to 160 characters for the tracker, 500 for the ticket, and 1,000 for notes."})
    previous = saved.get(resource_id) or legacy.get(resource_id) or {}
    if payload.get("expected_updated_at", "") != previous.get("updated_at", ""):
        return _j(409, {"error": "This tracker changed. Refresh and try again."})
    tracker = {"owner": owner, "ticket": ticket, "notes": notes, "updated_at": datetime.now(timezone.utc).isoformat()}
    name = str(payload.get("resource_name") or "").strip()[:300]
    if name:
        tracker["name"] = name
    # Preserve an empty tracker after clearing it so a legacy finding assignment cannot reappear.
    body = json.dumps({"version": 1, "items": {**saved, resource_id: tracker}}, separators=(",", ":"))
    if len(body.encode()) > MAX_DOC_BYTES:
        return _j(413, {"error": "The tracker file is too large."})
    stored = (svc.config_store.put_new(RESOURCE_TRACKERS, body) if etag is None
              else svc.config_store.put_if_match(RESOURCE_TRACKERS, body, etag))
    if not stored:
        return _j(409, {"error": "A tracker changed while this was saving. Refresh and try again."})
    audited = _log(svc, user, "resource-tracker", {"resource_trackers": {resource_id: previous} if previous else {}},
                   {"resource_trackers": {resource_id: tracker}}, etag, headers, extra={"object": RESOURCE_TRACKERS})
    return _j(200, {"tracker": tracker, "audited": audited})


STATE_OF = {"suppress": "SUPPRESSED", "resolve": "RESOLVED"}
CLEARING = ("unsuppress", "reopen", "clear")


def valid_reopen_date(value):
    try:
        day = date.fromisoformat(value)
        return day.isoformat() == value and day > datetime.now(timezone.utc).date()
    except (TypeError, ValueError):
        return False


def suppress_route(svc, route: str, payload: dict, user: str, headers) -> tuple[int, str, str] | None:
    """Manual status of a finding. SUPPRESSED stays until removed. RESOLVED lasts until a scan finds the issue
    again (the viewer then shows it as open again). Every action is kept in the entry's own history and in the audit trail."""
    if route == "suppressions":
        items, _ = read_suppressions(svc)
        return _j(200, {"items": items})
    if route not in STATE_OF and route not in CLEARING and route != "finding-ownership":
        return None
    key = str(payload.get("key") or "").strip()
    if not key or len(key) > 600:
        return _j(400, {"error": "key is required"})
    reason = str(payload.get("reason") or "").strip()
    if route in STATE_OF and len(reason) < 3:
        return _j(400, {"error": "Give a short reason, so the next person knows why."})
    old, etag = read_suppressions(svc)
    new = dict(old)
    timestamp = datetime.now(timezone.utc)
    now = timestamp.isoformat(timespec="seconds")
    prev = new.get(key) or {}
    if route == "unsuppress" and prev.get("state") == "RESOLVED":
        return _j(409, {"error": "This finding is already resolved."})
    if route in CLEARING and prev.get("state", "SUPPRESSED") == "CLEARED":
        return _j(200, {"ok": True, "items": new, "unchanged": True})
    if route in CLEARING and not prev:
        return _j(200, {"ok": True, "items": new, "unchanged": True})
    state = STATE_OF.get(route, "CLEARED")
    hist = list(prev.get("history") or []) or ([{"at": prev["at"], "by": prev.get("by"), "action": "suppressed", "reason": prev.get("reason")}] if prev.get("at") else [])
    item = {**prev, **{k: str(payload[k])[:300] for k in ("rule_id", "resource_id", "resource_name") if payload.get(k)}}
    if route == "finding-ownership":
        owner = str(payload.get("owner") or "").strip()
        ticket = str(payload.get("ticket") or "").strip()
        if len(owner) > 160 or len(ticket) > 500 or any(ord(c) < 32 for c in owner + ticket):
            return _j(400, {"error": "Enter a tracker up to 160 characters and a ticket up to 500 characters."})
        item.setdefault("state", "SUPPRESSED" if prev else "CLEARED")
        item.update(owner=owner, ticket=ticket)
        hist.append({"at": now, "by": user, "action": "updated ownership"})
    else:
        expiry = str(payload.get("expires_on") or "").strip() if route == "suppress" else ""
        if expiry:
            if not valid_reopen_date(expiry):
                return _j(400, {"error": "Choose a reopening date after today (UTC)."})
            item["expires_on"] = expiry
        else:
            item.pop("expires_on", None)
        action = {"suppress": "suppressed", "resolve": "marked resolved"}.get(
            route, "reopened by hand" if prev.get("state") == "RESOLVED" else "suppression removed")
        hist.append({"at": now, "by": user, "action": action, **({"reason": reason[:500]} if reason else {}),
                     **({"expires_on": expiry} if expiry else {})})
        item.update(state=state, reason=reason[:500] or prev.get("reason", ""), by=user, at=now)
    new[key] = {**item, "history": hist[-30:]}
    if not _write_suppressions(svc, new, etag):
        return _j(409, {"error": "someone else changed the suppressions at the same moment. Try again."})
    audited = _log(svc, user, route, _as_doc(old), _as_doc(new), etag, headers, extra={"object": SUPPRESSIONS})
    return _j(200, {"ok": True, "items": new, "audited": audited})


def serve(svc, method: str, url: str, headers: dict | None = None, body: bytes | None = None) -> tuple[int, str, str]:
    try:
        return _serve(svc, method, url, headers, body)
    except Exception as e:  # noqa: BLE001 - an uncaught error would reach the user as a bare "502"
        log.exception("admin request failed")
        return _j(500, {"error": _why(e)})


def _investigations(svc, method, body, user, headers):
    """Shared administrator case notes. Only a small evidence summary is persisted."""
    from datetime import date
    if _headers(headers).get("x-compass-role") != "administrator":
        return _j(403, {"error": "Administrator access required."})
    if method not in ("POST", "GET"):
        return _j(405, {"error": "Unsupported method."})
    key = "compass-investigations-v1.json"
    raw, etag = svc.config_store.get_with_etag(key)
    items = json.loads(raw)["items"] if raw else {}
    if method == "GET":
        return _j(200, {"items": list(items.values())})
    if not body or len(body) > 32000:
        return _j(400, {"error": "Invalid investigation size."})
    try:
        data = json.loads(body)
        limits = {"resource": 512, "region": 100, "path": 3000, "name": 300, "owner": 160,
                  "notes": 1500, "status": 32, "due": 10, "impact": 32, "application": 120,
                  "event": 512, "when": 64, "action": 240, "summary": 600, "rule": 100,
                  "verification": 500, "expected": 64}
        if not isinstance(data, dict) or set(data) - set(limits):
            raise ValueError()
        row = {}
        for field, limit in limits.items():
            value = data.get(field, "")
            if not isinstance(value, str) or len(value) > limit or any(ord(c) < 32 and c not in "\n\t\r" for c in value):
                raise ValueError()
            row[field] = value.strip()
        if not row["resource"].startswith("ocid1.") or not row["path"] or not row["region"]:
            raise ValueError()
        if row["status"] not in ("Open", "Assigned", "In progress", "Pending verification", "Resolved", "Reopened"):
            raise ValueError()
        if row["impact"] not in ("Unclassified", "Low", "Medium", "High", "Critical"):
            raise ValueError()
        if row["due"]:
            date.fromisoformat(row["due"])
        if row["status"] == "Assigned" and not row["owner"]:
            return _j(400, {"error": "Enter the owner before assigning."})
        if row["status"] == "Resolved" and not row["verification"]:
            return _j(400, {"error": "Record how you verified the fix before resolving."})
    except (ValueError, TypeError):
        return _j(400, {"error": "Check investigation fields and date."})
    ident = hashlib.sha256(json.dumps([row[k] for k in ("resource", "region", "path")]).encode()).hexdigest()
    old = items.get(ident, {})
    if row.pop("expected") != old.get("updated", ""):
        return _j(409, {"error": "Investigation changed. Reload cases before editing."})
    now = datetime.now(timezone.utc).isoformat()
    history = old.get("history", [])[:]
    if old.get("status") != row["status"]:
        history.append({"at": now, "status": row["status"], "by": user})
    row.update(id=ident, created=old.get("created", now), updated=now, history=history[-30:])
    items[ident] = row
    content = json.dumps({"items": items}, separators=(",", ":"))
    if len(content.encode()) > MAX_DOC_BYTES:
        return _j(413, {"error": "Investigation storage is full."})
    saved = (svc.config_store.put_new(key, content) if raw is None else
             etag is not None and svc.config_store.put_if_match(key, content, etag))
    if not saved:
        return _j(409, {"error": "Investigations changed. Reload cases and retry."})
    audited = _log(svc, user, "investigation", {"status": old.get("status")},
                   {"status": row["status"], "id": ident}, etag, headers, extra={"object": key, "case_id": ident})
    return _j(200, {"item": row, "audited": audited})

def _serve(svc, method: str, url: str, headers: dict | None = None, body: bytes | None = None) -> tuple[int, str, str]:
    method = method.upper()
    parsed_url = urlparse(url or "/")
    path = parsed_url.path.rstrip("/")
    route = path.rsplit("/api/admin/", 1)[-1] if "/api/admin/" in path else ""
    user = identity(headers)
    if route == "investigations":
        return _investigations(svc, method, body, user, headers)
    if route == "path-check":
        if method not in ("POST", "GET") or _headers(headers).get("x-compass-role") != "administrator":
            return _j(403, {"error": "Administrator access required."})
        try:
            args = json.loads(body or b"{}") if method == "POST" else dict(parse_qsl(parsed_url.query))
        except (ValueError, TypeError):
            return _j(400, {"error": "Invalid path check."})
        if not isinstance(args, dict):
            return _j(400, {"error": "Invalid path check."})
        from .path_check import analyze
        return _j(*analyze(svc.ctx, method, args))
    if route in ("dependencies", "resource-snapshot"):
        if method != "GET" or _headers(headers).get("x-compass-role") != "administrator":
            return _j(403, {"error": "Administrator access required."})
        from .dependencies import dependencies, resource_snapshot
        params = dict(parse_qsl(parsed_url.query))
        reader = getattr(svc, "v3_reader", None)
        if route == "resource-snapshot":
            return _j(*resource_snapshot(reader, params))
        return _j(*dependencies(svc.ctx, params, reader))
    if route.startswith("fleet-"):
        if method != "GET" or _headers(headers).get("x-compass-role") != "administrator":
            return _j(403, {"error": "Central administrator access required."})
        if not os.environ.get("FLEET_PREFIX"):
            return _j(404, {"error": "Fleet master is disabled."})
        from .fleet_master import FleetStore, serve as serve_fleet
        return _j(*serve_fleet(FleetStore(svc.ctx), route, dict(parse_qsl(parsed_url.query))))
    if method == "POST" and route in {"suppress", "unsuppress", "bulk-suppress"}:
        if user.startswith("unknown ("):
            return _j(403, {"error": "Sign in to change a finding suppression."})
        h = _headers(headers)
        if h.get("origin") or h.get("fn-http-h-origin"):
            content = h.get("fn-http-h-content-type") or h.get("content-type") or ""
            if str(content).partition(";")[0].strip().lower() != "application/json":
                return _j(415, {"error": "Send suppression changes as JSON."})
    if body and len(body) > MAX_DOC_BYTES:
        return _j(413, {"error": "document too large"})
    try:
        payload = json.loads(body) if body and body.strip() else {}
    except ValueError:
        return _j(400, {"error": "request body is not valid JSON"})


    if route == "pa-check" and method in ("GET", "POST"):
        from .pa_catalog import CATALOG, PRIORITIES, PRIORITY_KEY, check_details, priorities
        rule_id = dict(parse_qsl(parsed_url.query)).get("rule") if method == "GET" else payload.get("rule")
        catalog_row = next((row for row in CATALOG if row[0] == rule_id), None)
        if catalog_row is None:
            return _j(404, {"error": "Unknown Privileged Access check."})
        if method == "GET":
            return _j(200, {**check_details(svc, catalog_row), "priority": priorities(svc.config_store)[rule_id]})
        if user.startswith("unknown ("):
            return _j(403, {"error": "Sign in to change Privileged Access priorities."})
        priority = payload.get("priority")
        if priority not in PRIORITIES:
            return _j(400, {"error": "Choose Critical, High, Medium, or Low."})
        raw, tag = svc.config_store.get_with_etag(PRIORITY_KEY)
        old = json.loads(raw) if raw else {}
        new = {**old, rule_id: priority}
        content = json.dumps(new)
        saved = svc.config_store.put_if_match(PRIORITY_KEY, content, tag) if raw else svc.config_store.put_new(PRIORITY_KEY, content)
        if not saved:
            return _j(409, {"error": "Another administrator updated priorities. Refresh and try again."})
        _log(svc, user, "updated Privileged Access priority", old, new, tag, headers,
             extra={"object": PRIORITY_KEY, "rule_id": rule_id})
        return _j(200, {"priority": priority})
    if method == "GET" and route == "access-overview":
        from . import high_risk_items as risk
        from .privileged_access import profiles
        from .db.backend import selected_mysql
        def read_reviews():
            return {r["id"]: r for _, r in risk.documents(svc.config_store, "risk-reviews/")}
        if selected_mysql():
            # Reuse the request thread's TLS session. A transient pool would
            # fetch Vault credentials and open three fresh sessions per visit.
            items = {**profiles(svc.store), **risk.event_items(svc)}
            decisions = read_reviews()
        else:
            with ThreadPoolExecutor(max_workers=3) as pool:
                identities = pool.submit(profiles, svc.store)
                events = pool.submit(risk.event_items, svc)
                reviews = pool.submit(read_reviews)
                items = {**identities.result(), **events.result()}
                decisions = reviews.result()
        now = datetime.now(timezone.utc)
        counts = {"Granted": 0, "Attention Needed": 0, "Rejected requests": 0}
        for rid, item in items.items():
            status = risk.review_status(item, decisions.get(rid), now)
            counts[status] += 1
        return _j(200, counts)
    if method == "GET" and route in ("access-identities","access-events","access-reviews","access-context"):
        from . import high_risk_items as risk
        from .privileged_access import profiles, with_priorities
        from .pa_catalog import priorities
        if route == "access-reviews":
            return _j(200, {"reviews":{r["id"]:r for _,r in risk.documents(svc.config_store,"risk-reviews/")}})
        if route == "access-context":
            doc, _ = _read(svc)
            descriptions = {r["id"]: r["description"] for r in (doc or {}).get("rules", []) if r.get("description")}
            return _j(200, {"regions":svc.ctx.subscribed_regions(),"home":svc.ctx.home_region,"tenancy_id":svc.ctx.tenancy_id,
                            "rule_descriptions":descriptions})
        is_inventory = route == "access-identities"
        if is_inventory:
            from .privileged_access import attach_secret_dates
            rows = profiles(svc.store).values()
            attach_secret_dates(svc.store, rows)
        else:
            rows = risk.event_items(svc).values()
        rows = with_priorities(rows, priorities(svc.config_store), svc.store if is_inventory else None)
        from .viewer import _compartment_names
        compartment_ids = {row["compartment"] for row in rows if row.get("compartment")}
        paths = _compartment_names(svc).lookup(compartment_ids) if compartment_ids else {}
        for row in rows:
            compartment = row.get("compartment")
            path = "/" if compartment == svc.ctx.tenancy_id else paths.get(compartment)
            if path:
                row["compartment_path"] = path
                if row["kind"] == "Confidential application":
                    row["domain_compartment_path"] = path
        return _j(200, {"items":[dict({k:v for k,v in row.items() if k not in ("credentials","credential_note")},version=risk.review_version(row)) for row in rows]})
    if method == "POST" and route == "access-findings":
        from borneo.exception import InvalidAuthorizationException
        from .viewer import apply_suppressions
        rid, after = payload.get("id"), payload.get("after", "")
        if not isinstance(rid, str) or not 0 < len(rid) <= 2048 or not isinstance(after, str) or not re.fullmatch(r"(?:[a-f0-9]{12})?", after):
            return _j(400, {"error": "Invalid resource or findings cursor."})
        try:
            rows, cursor = svc.store.resource_findings(rid, after)
        except InvalidAuthorizationException:
            log.exception("NoSQL rejected the Related findings lookup")
            return _j(503, {"error": "Compass could not authenticate to the findings database. Try again."})
        return _j(200, {**apply_suppressions(svc, {"findings": rows}), "next": cursor})
    if method=="POST" and route=="access-credentials":
        from .privileged_access import profiles
        row=profiles(svc.store).get(payload.get("id"))
        if not row:
            return _j(404, {"error":"Profile is no longer present."})
        return _j(200,{k:row.get(k) for k in ("credentials","credential_note")})
    if route == "portal-alerts" and method in ("GET", "POST"):
        from .alert_hub import ACCESS_WARNING, acknowledge, dismissal_key, legacy_access_warning
        if user.startswith("unknown ("):
            return _j(403, {"error":"Sign in to view or dismiss alerts."})
        if method == "POST":
            ids = payload.get("ids") if isinstance(payload, dict) else None
            if not isinstance(ids, list) or not 0 < len(ids) <= 200 or not all(
                    isinstance(i, str) and re.fullmatch(r"(?:[a-f0-9]{64}|cost-spike:\d{4}-\d{2}-\d{2})", i) for i in ids):
                return _j(400, {"error":"Invalid alert IDs."})
            if not acknowledge(svc.config_store, user, ids):
                return _j(409, {"error":"Dismissal changed concurrently. Please retry."})
            return _j(200, {"dismissed":True})
        from .alert_hub import recent
        query = dict(parse_qsl(parsed_url.query))
        if "record" in query:
            if user.startswith("unknown ("):
                return _j(403, {"error":"Sign in to view this alert."})
            key = query["record"]
            if re.fullmatch(r"changes/type=[A-Za-z0-9_:-]+/res=[a-f0-9]{16}/\d{10}__[a-f0-9]{24}\.json",key):
                from .history_shape import compact_change
                row = svc.history_store.get_json(key) if svc.history_store else None
                return _j(200, {"change":compact_change(row)}) if row else _j(404, {"error":"This configuration change is unavailable."})
            if re.fullmatch(r"audit-alerts/dt=(?:\d{4}-\d{2}-\d{2}|unknown)/[A-Za-z0-9_.-]+__[A-Za-z0-9_.-]+\.json",key):
                row = svc.history_store.get_json(key) if svc.history_store else None
                return _j(200, {"event":row}) if row else _j(404, {"error":"This Audit alert is unavailable."})
            if re.fullmatch(r"\d{4}-\d{2}-\d{2}/AD-\d+/[0-9a-f]{64}", key):
                from .audit_detections import describe
                row = svc.store.get_json("audit-detections/" + key + ".json")
                return _j(200, {"detection":describe(row)}) if row else _j(404, {"error":"This detection is no longer available."})
            if re.fullmatch(r"\d{4}-\d{2}/[0-9a-f]{64}", key):
                row = svc.store.get_json("risk-events/" + key + ".json")
                return _j(200, {"event":row}) if row else _j(404, {"error":"This access event is no longer available."})
            if re.fullmatch(r"\d{4}-\d{2}-\d{2}/[0-9a-f]{64}", key):
                row = svc.store.get_json("portal-alerts/" + key + ".json")
                if row and row.get("source") == "privileged-access" and row.get("title") == ACCESS_WARNING:
                    activity = row.get("activity")
                    if activity is None:
                        activity = legacy_access_warning(svc, row)
                    return _j(200, {"alert": {k: v for k, v in row.items() if k != "activity"}, "activity": activity})
                if row and row.get("source") == "audit-detections" and not row.get("links"):
                    import hashlib
                    from .high_risk_items import documents
                    from .audit_detections import describe
                    rule = re.search(r"\bAD-\d+\b", row.get("message",""))
                    if rule:
                        for path, item in documents(svc.store, "audit-detections/"+key[:10]+"/"+rule[0]+"/"):
                            source_id = path.rsplit("/",1)[-1].removesuffix(".json")
                            if hashlib.sha256(("audit-detections|"+source_id).encode()).hexdigest() == row["event_id"]:
                                return _j(200, {"detection":describe(item)})
                return _j(200, {"alert":row}) if row else _j(404, {"error":"This alert is no longer available."})
            return _j(400, {"error":"Invalid alert link."})
        dismissed = svc.config_store.get_json(dismissal_key(user)) or {}
        alerts = []
        for alert in recent(svc.store):
            if alert["event_id"] in dismissed:
                continue
            if alert.get("source") == "privileged-access" and alert.get("title") == ACCESS_WARNING and not alert.get("resource"):
                try:
                    if activity := legacy_access_warning(svc, alert):
                        alert = {**alert, "resource": activity["resource"]}
                except Exception:
                    log.warning("Could not resolve the target of an older access warning", exc_info=True)
            alerts.append(alert)
        return _j(200,{"alerts":alerts,
                       "dismissedCosts":[k for k in dismissed if k.startswith("cost-spike:")]})
    if route == "credential-privilege" and method == "GET":
        from .audit_detections import OCID, privilege_subject
        from .privileged_access import profiles
        if user.startswith("unknown ("):
            return _j(403, {"error": "Sign in to view privilege evidence."})
        rid = dict(parse_qsl(parsed_url.query)).get("user", "")
        if not rid.startswith("ocid1.user.") or not OCID.fullmatch(rid):
            return _j(400, {"error": "Invalid user OCID."})
        profile = profiles(svc.store).get(rid)
        subject = privilege_subject(profile, "User", rid) if profile and profile["kind"] == "User" else None
        return _j(200, {"subject": subject})
    if route in ("audit-detections", "registry-activity") and method == "GET":
        from .audit_detections import describe
        from .high_risk_items import documents
        if user.startswith("unknown ("):
            return _j(403, {"error":"Sign in to view Audit detections."})
        try:
            query = dict(parse_qsl(parsed_url.query))
            if "day" not in query:
                token = query.get("next")
                if token and len(token) > 8192:
                    raise ValueError("Invalid continuation")
                store = svc.store.select(route + "/") if hasattr(svc.store, "select") else svc.store
                items, following = store.document_page(route + "/", token, 40)
                if route == "audit-detections":
                    items = [describe(item) for item in items]
                return _j(200, {"items": items, "next": following})
            day = date.fromisoformat(query["day"]).isoformat()
        except ValueError:
            return _j(400, {"error":"Select a valid UTC date."})
        if route == "registry-activity":
            return _j(200, {"items": [item for _, item in documents(svc.store, f"registry-activity/{day}/")]})
        return _j(200, {"items":[describe(item) for _, item in documents(svc.store, f"audit-detections/{day}/")]})
    if route == "service-cost-anomalies" and method == "GET":
        if user.startswith("unknown ("):
            return _j(403, {"error":"Sign in to view billing data."})
        if not os.environ.get("FINOPS_WEB_BUCKET"):
            return _j(503, {"error":"FinOps is unavailable."})
        from compass_finops.func import service_cost_anomalies
        from .pa_catalog import priorities
        data = service_cost_anomalies()
        priority = priorities(svc.config_store)["PA-1.7"]
        return _j(200, {**data, "items": [dict(item, priority=priority) for item in data.get("items", [])]})
    if route in ("risk-review", "risk-compute", "risk-prices"):
        from . import high_risk_items as risk
        if user.startswith("unknown ("):
            return _j(403, {"error":"Sign in to the Compass admin portal."})
        if method == "GET" and route == "risk-prices":
            return _j(200, risk.price_reference())
        if method == "GET" and route == "risk-compute":
            if not os.environ.get("FINOPS_WEB_BUCKET"):
                return _j(200, {"items":[], "note":"FinOps is unavailable."})
            from compass_finops.func import compute_cost_spikes
            return _j(200, {"items":compute_cost_spikes()})
        if method == "POST" and route == "risk-review":
            request_headers = _headers(headers)
            origin = request_headers.get("origin") or request_headers.get("fn-http-h-origin")
            content_type = request_headers.get("content-type") or request_headers.get("fn-http-h-content-type") or ""
            if origin and str(content_type).split(";", 1)[0].strip().lower() != "application/json":
                return _j(415, {"error":"Send review decisions as JSON."})
            rid, decision = payload.get("id"), payload.get("decision")
            comment = payload.get("comment", "")
            if not isinstance(comment, str) or len(comment.strip()) > 2000:
                return _j(400, {"error":"Review comments must contain at most 2,000 characters."})
            items = risk.inventory(svc)
            if isinstance(rid,str) and rid.startswith("compute-") and os.environ.get("FINOPS_WEB_BUCKET"):
                from compass_finops.func import compute_cost_spikes
                items.update((p["id"],p) for p in compute_cost_spikes())
            item = items.get(rid)
            if not item or decision not in ("grant","deny"):
                return _j(400, {"error":"Choose an available item and a review decision."})
            now = datetime.now(timezone.utc)
            until = None
            if decision == "grant":
                try:
                    until = datetime.fromisoformat(payload["until"].replace("Z","+00:00"))
                    if until.tzinfo is None or until <= now:
                        raise ValueError()
                except (TypeError,ValueError,KeyError,AttributeError):
                    return _j(400, {"error":"Choose a future expiration time."})
            key = "risk-reviews/"+risk.digest(rid)+".json"
            raw, tag = svc.config_store.get_with_etag(key)
            old = json.loads(raw) if raw else {}
            version = risk.review_version(item)
            if payload.get("version") != version or payload.get("revision") != old.get("at"):
                return _j(409, {"error":"This item changed. Reopen Privileged Access to review it again."})
            review = {"id":rid,"version":version,"decision":decision,"by":user,"until":until.isoformat() if until else None,"at":now.isoformat()}
            review["comment"] = comment.strip()
            content = json.dumps(review)
            saved = svc.config_store.put_if_match(key,content,tag) if raw else svc.config_store.put_new(key,content)
            if not saved:
                return _j(409, {"error":"Another reviewer saved a decision. Refresh Privileged Access."})
            _log(svc,user,"review high risk item",old,review,tag,headers,extra={"object":key})
            return _j(200,review)
        return _j(405, {"error":"Unsupported method"})
    if route in ("privileged-profiles", "privileged-activity", "privileged-alerts"):
        from . import privileged_access as pa
        if method == "GET" and route == "privileged-profiles":
            from . import high_risk_items as risk
            items = list(risk.inventory(svc).values())
            reviews = {r["id"]:r for _,r in risk.documents(svc.config_store,"risk-reviews/")}
            return _j(200, {"reviews":reviews,"profiles":[dict(p,version=risk.review_version(p)) for p in items],"regions":svc.ctx.subscribed_regions(),"home":svc.ctx.home_region})
        if method == "GET" and route == "privileged-alerts":
            return _j(200, {"alerts":svc.store.get_json(pa.ALERTS) or []})
        if method == "POST" and route == "privileged-activity":
            from . import high_risk_items as risk
            rid = payload.get("id")
            if payload.get("direction") == "grant-history":
                from .alert_hub import grant_history_prefix
                if not isinstance(rid, str) or not 0 < len(rid) <= 2048:
                    return _j(400, {"error": "Invalid profile ID."})
                prefix = grant_history_prefix(rid)
                store = svc.store.select(prefix) if hasattr(svc.store, "select") else svc.store
                try:
                    rows, following = store.document_page(prefix, payload.get("next"), 20)
                except ValueError:
                    return _j(400, {"error": "Invalid history page."})
                return _j(200, {"rows": rows, "next": following})
            profile = pa.profiles(svc.store).get(rid)
            if not profile and isinstance(rid,str) and rid.startswith("audit-"):
                profile = risk.inventory(svc).get(rid)
            if not profile and isinstance(rid,str) and rid.startswith("compute-") and os.environ.get("FINOPS_WEB_BUCKET"):
                from compass_finops.func import compute_cost_spikes
                profile = next((p for p in compute_cost_spikes() if p["id"]==rid),None)
            if payload.get("direction") == "update-explanation" and profile:
                from .profile_history import explain
                return _j(200, explain(svc, profile))
            if profile and profile.get("resource_id"):
                profile = dict(profile,id=profile["resource_id"])
            direction = payload.get("direction")
            if not profile or direction not in ("actor","target"):
                return _j(400, {"error":"Choose a privileged profile and activity type."})
            if payload.get("live"):
                return _j(200, pa.live_audit(svc,profile,payload))
            return _j(200, pa.activity(svc.v3_reader,profile,direction,payload.get("next")))
        return _j(405, {"error":"Unsupported method"})
    if route in ("bulk-finding-status", "bulk-suppress") and method == "POST":
        action, reason, rows = payload.get("action"), str(payload.get("reason") or "").strip(), payload.get("rows")
        if route == "bulk-suppress" and action != "suppress":
            return _j(400, {"error": "This action only suppresses findings."})
        expiry = payload.get("expires_on") or ""
        if expiry and (action != "suppress" or not valid_reopen_date(expiry)):
            return _j(400, {"error": "Choose a reopening date after today (UTC)."})
        if action not in ("suppress", "resolve") or not 3 <= len(reason) <= 500:
            return _j(400, {"error": "Choose an action and enter a reason (3â€“500 characters)."})
        if not isinstance(rows, list) or not 1 <= len(rows) <= 100 or any(
                not isinstance(r, dict) or not isinstance(r.get("key"), str) or not 0 < len(r["key"]) <= 600 for r in rows):
            return _j(400, {"error": "Invalid findings selection."})
        filters = payload.get("filters")
        if not isinstance(filters, list) or not filters or any(
                not isinstance(f, dict) or not isinstance(f.get("value"), str) or not f["value"].strip()
                or f.get("label") not in {"Search", "Category", "CIS", "Severity", "Rule", "Resource", "State",
                                         "Type", "Resource type", "Compartment", "Region", "First seen", "Last seen"}
                for f in filters):
            return _j(400, {"error": "Apply a Findings filter and review the matches before confirming."})
        categories = [f["value"].strip().casefold() for f in filters if f["label"] == "Category"]
        if categories:
            config, _ = _read(svc)
            configured = {r["id"]: r.get("categories") or [] for r in (config or {}).get("rules", [])}
        for row in rows:
            rid, sep, rest = row["key"].partition("|")
            resource = rest.partition("|")[0]
            if not sep or not resource or rid != row.get("rule_id") or resource != row.get("resource_id"):
                return _j(400, {"error": "A finding no longer matches the selected resource. Refresh the results."})
            if categories:
                labels = configured.get(rid, [])
                if isinstance(labels, str):
                    labels = labels.split(",")
                if any(c not in {label.strip().casefold() for label in labels} for c in categories):
                    return _j(400, {"error": "A selected finding falls outside the configured category."})
            for f in filters:
                if f["label"] in {"Rule", "Search"}:
                    terms = f["value"].lower().split() if f["label"] == "Search" else [f["value"].strip().lower()]
                    for term in terms:
                        if re.fullmatch(r"(?:cis|nist|tag|cus|gov|net|sto|pa|ad|obp)-(?:[a-z]+-)?[0-9]+(?:[.-][a-z0-9]+)*", term) and term != rid.lower():
                            return _j(400, {"error": "A selected finding falls outside the rule filter."})
        old, etag = read_suppressions(svc)
        new, changed = dict(old), {}
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        for row in rows:
            key = row["key"]
            prev = new.get(key, {})
            if prev.get("state") == STATE_OF[action] and prev.get("reason") == reason and (prev.get("expires_on") or "") == expiry:
                continue
            history = list(prev.get("history") or [])
            history.append({"at": timestamp, "by": user, "action": "suppressed" if action == "suppress" else "marked resolved", "reason": reason, **({"expires_on": expiry} if expiry else {})})
            item = {**prev, **{field:str(row[field])[:300] for field in ("rule_id","resource_id","resource_name") if row.get(field)},
                    "state": STATE_OF[action], "reason": reason, "at": timestamp, "by": user, "history": history[-30:]}
            if expiry:
                item["expires_on"] = expiry
            else:
                item.pop("expires_on", None)
            new[key] = changed[key] = item
        if changed:
            if not _write_suppressions(svc, new, etag):
                return _j(409, {"error":"Another update was saved. Retry the remaining matches."})
            _log(svc, user, action, _as_doc(old), _as_doc(new), etag, headers, extra={"object": SUPPRESSIONS})
        return _j(200, {"items": {r["key"]:new[r["key"]] for r in rows}})
    if route in ("advisory-rules", "advisory-findings"):
        from . import advisor
        if user.startswith("unknown ("):
            return _j(403, {"error": "Sign in to view Cloud Advisor."})
        from . import advisory_view
        query = parse_qs(parsed_url.query)
        if route == "advisory-rules" and method == "GET" and "diagnostics" in query:
            if _headers(headers).get("x-compass-role") != "administrator":
                return _j(403, {"error": "Administrator access is required."})
            return _j(200, advisory_view.diagnostics(svc))
        if route == "advisory-findings" and method == "GET" and "reviews" in query:
            return _j(200, {"items": svc.config_store.get_json(advisory_view.SUPPRESSIONS) or {}})
        if route == "advisory-findings" and method == "POST":
            try:
                key, old, new, version = advisory_view.review(svc.config_store, payload or {}, user)
            except ValueError as error:
                return _j(400, {"error": str(error)})
            except RuntimeError as error:
                return _j(409, {"error": str(error)})
            if new != old:
                _log(svc, user, "restore advisory" if new is None else "suppress advisory", old or {}, new or {},
                     version, headers, extra={"object": advisory_view.SUPPRESSIONS, "finding":key})
            return _j(200, {"key": key, "review": new})
        if route == "advisory-rules" and method == "PUT":
            if _headers(headers).get("x-compass-role") != "administrator":
                return _j(403, {"error": "Administrator access is required."})
            if not isinstance(payload, dict) or not isinstance(payload.get("id"), str) or payload["id"] not in advisor.CATALOG or type(payload.get("enabled")) is not bool:
                return _j(400, {"error": "Choose a valid advisory rule and state."})
            if not advisor.save_enabled(svc.config_store, payload["enabled"], payload["id"]):
                return _j(409, {"error": "Settings changed concurrently. Refresh and retry."})
        elif method != "GET":
            return _j(405, {"error": "Unsupported method."})
        if route == "advisory-rules":
            return _j(200, {"rules": advisor.rules(svc.config_store)})
        rule = query.get("rule", [advisor.RULE])[0]
        if "related" in query or rule == "all":
            try:
                if "related" in query:
                    return _j(200, advisory_view.related_access(svc, query["related"][0], query.get("actor", [])))
                token = query.get("page", [""])[0]
                if len(token) > 4096:
                    raise ValueError("Invalid advisory cursor.")
                return _j(200, advisory_view.page(svc, query.get("source", [""])[0], token))
            except ValueError as error:
                return _j(400, {"error":str(error)})
        if rule in advisor.CATALOG and (advisor.CATALOG[rule].get("cis") or advisor.CATALOG[rule].get("configuration_rule")):
            return _j(200, {"enabled":False,"items":[],"errors":[]})
        if rule not in advisor.CATALOG:
            return _j(400, {"error":"Unknown advisory rule."})
        if not advisor.enabled(svc.config_store, rule):
            return _j(200, {"enabled": False, "items": [], "errors": []})
        if rule != advisor.RULE:
            token = query.get("page", [None])[0]
            if token and len(token) > 4096:
                return _j(400, {"error":"Invalid advisory page."})
            from . import advisory_inventory
            try:
                result = advisory_inventory.read(svc.store, rule, token)
            except ValueError as error:
                return _j(400, {"error":str(error)})
            return _j(200, {"enabled":True, **result, "errors":[]})
        snapshot = svc.store.get_json(advisor.SNAPSHOT)
        if snapshot is None:
            return _j(200, {"enabled": True, "pending": True, "items": [], "errors": []})
        return _j(200, {"enabled": True, **snapshot, "errors": []})
    if route == "whoami" and method == "GET":
        role = (headers or {}).get("x-compass-role", "viewer")
        result = {"user": user, "email": identity_email(headers), "role": role}
        if role == "administrator" and os.environ.get("FLEET_PREFIX"):
            result["fleet"] = True
        return _j(200, result)
    if route == "cost-spike" and method in ("GET", "POST"):
        if not os.environ.get("FINOPS_WEB_BUCKET") or user.startswith("unknown ("):
            return _j(403, {"error": "Sign in to view billing alerts."})
        import hashlib
        from compass_finops.func import daily_cost_spike
        spike = daily_cost_spike()
        key = "cost-spike-dismissals/" + hashlib.sha256(user.encode()).hexdigest() + ".json"
        if method == "POST":
            if spike and spike["day"] == payload.get("day"):
                svc.config_store.put_json(key, {"day": spike["day"]})
            return _j(200, {"dismissed": True})
        if spike and (svc.config_store.get_json(key) or {}).get("day") == spike["day"]:
            spike = None
        return _j(200, {"spike": spike})
    if route == "finops-dashboard" and method == "GET":
        if not (os.environ.get("FINOPS_WEB_BUCKET") or os.environ.get("FINOPS_PERIOD_PREFIX") == "priced:"):
            return _j(404, {"error": "FinOps is unavailable."})
        if user == "unknown (the gateway did not pass the user)":
            return _j(401, {"error": "Sign in to view billing data."})
        from compass_finops.func import InvalidRequest, RollingCacheUnavailable, dashboard_data
        from oci.exceptions import ServiceError
        candidates = {str(k).lower(): v for k, v in (headers or {}).items()}
        filters = candidates.get("x-finops-filters") or candidates.get("fn-http-h-x-finops-filters") or ""
        if isinstance(filters, list):
            filters = filters[0] if len(filters) == 1 else ""
        try:
            return _j(200, dashboard_data(parsed_url, filters))
        except InvalidRequest as error:
            return _j(400, {"error": str(error)})
        except RollingCacheUnavailable as error:
            log.warning("FinOps rolling cache unavailable: %s", type(error).__name__)
            return _j(503, {"error": "Recent cost data is temporarily unavailable."})
        except ServiceError as error:
            log.exception("FinOps OCI request failed")
            detail = f"OCI {error.operation_name} returned HTTP {error.status} ({error.code})."
            if error.request_id:
                detail += f" Request ID {error.request_id}."
            return _j(502, {"error": "FinOps could not load billing data.", "detail": detail})
        except Exception:
            log.exception("authenticated FinOps request failed")
            return _j(502, {"error": "FinOps could not load billing data."})
    if route == "activity-ignores" and method in ("GET", "PUT"):
        from .activity import GLOBAL_FIELDS, SETTINGS, current_ignored_fields, parse_fields, read_policy, update_global_fields
        from .events import CATEGORIES
        categories = [name for name, _, _ in CATEGORIES]
        policy, etag = read_policy(svc.config_store)
        saved = policy.get("categories", {})
        transitions = policy.get("transitions", {})
        if method == "GET":
            return _j(200, {"categories": categories, "fields": saved, "transitions": transitions, "etag": etag})
        category = payload.get("category")
        globally = payload.get("scope") == "all"
        if not globally and category not in categories:
            return _j(422, {"error": "Choose an Activity category."})
        try:
            fields = parse_fields(payload.get("fields"))
        except ValueError as e:
            return _j(422, {"error": str(e)})
        if not globally and payload.get("etag") != etag:
            return _j(409, {"error": "Activity settings changed. Reload the list and try again."})
        if globally:
            category = GLOBAL_FIELDS
            try:
                paths = parse_fields(payload.get("paths"))
                updated = update_global_fields(saved, paths, fields)
                doc, _ = _read(svc)
                legacy = ((doc or {}).get("change_tracking") or {}).get("activity_ignore_fields") or []
                before = current_ignored_fields(saved, legacy, transitions)
                now = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
                transitions = dict(transitions)
                for path in paths:
                    if (path in before) != (path in fields) and (path in before or path in transitions):
                        transitions[path] = [*transitions.get(path, []), {"at": now, "ignored": path in fields}]
            except ValueError as e:
                return _j(422, {"error": str(e)})
        else:
            updated = dict(saved)
            if fields:
                updated[category] = fields
            else:
                updated.pop(category, None)
        if updated != saved or transitions != policy.get("transitions", {}):
            value = json.dumps({"categories": updated, "transitions": transitions})
            written = (svc.config_store.put_if_match(SETTINGS, value, etag) if etag
                       else svc.config_store.put_new(SETTINGS, value))
            if not written:
                return _j(409, {"error": "Activity settings changed. Reload the list and try again."})
            _log(svc, user, "updated Activity ignore list", {}, {}, None, headers,
                 extra={"category": category, "before": sorted(before.intersection(paths)) if globally else saved.get(category, []), "after": fields})
        valid, current_etag = read_policy(svc.config_store)
        return _j(200, {"categories": categories, "fields": valid.get("categories", {}),
                        "transitions": valid.get("transitions", {}), "etag": current_etag})
    if route == "resource-trackers" and method in ("GET", "POST"):
        return _resource_trackers(svc, method, payload, user, headers)
    if route == "change-suppressions" and method == "POST":
        from .changes import CHANGE_SUPPRESSIONS, read_change_suppressions
        change_id = payload.get("change_id")
        suppressed = payload.get("suppressed")
        if not isinstance(change_id, str) or not re.fullmatch(r"[a-f0-9]{24}", change_id) or type(suppressed) is not bool:
            return _j(422, {"error": "Invalid change or suppression status."})
        started = perf_counter()
        old, etag = read_change_suppressions(svc.config_store)
        read_done = perf_counter()
        items = dict(old)
        if suppressed:
            items.setdefault(change_id, {"by": user, "at": datetime.now(timezone.utc).isoformat()})
        else:
            items.pop(change_id, None)
        if old != items:
            value = json.dumps({"items": items})
            written = (svc.config_store.put_if_match(CHANGE_SUPPRESSIONS, value, etag) if etag else
                       svc.config_store.put_new(CHANGE_SUPPRESSIONS, value))
            if not written:
                return _j(409, {"error": "The change suppression list was updated. Try again."})
            write_done = perf_counter()
            _log(svc, user, "suppressed a change" if suppressed else "restored a change", {}, {}, etag, headers,
                 extra={"object": CHANGE_SUPPRESSIONS, "change_id": change_id})
            log.info("Change suppression timing read=%.3fs write=%.3fs admin_audit=%.3fs",
                     read_done - started, write_done - read_done, perf_counter() - write_done)
        return _j(200, {"suppressed": suppressed})
    if (route, method) in (("audit-report", "GET"), ("report-evidence", "POST")):
        from . import audit_report
        try:
            if route == "audit-report":
                doc, _ = _read(svc)
                params = dict(parse_qsl(parsed_url.query, keep_blank_values=True))
                return _j(200, audit_report.snapshot(svc, doc or {"rules": []}, params))
            return _j(200, audit_report.evidence(svc, payload))
        except ValueError as e:
            return _j(422, {"error": str(e)})
    if route in ("audit-event-preview", "audit-event-add") and method == "POST":
        return _audit_alert(svc, route, payload, user, headers)
    if route == "audit-coverage" and method == "GET":
        from .audit_alerts import AuditAlertError, coverage
        try:
            return _j(200, coverage(svc))
        except AuditAlertError as e:
            return _j(e.status, {"error": str(e)})
    if route == "rule-preview" and method == "POST":
        from .rule_preview import preview_rule
        doc, _ = _read(svc)
        try:
            return _j(200, preview_rule(svc, doc, payload))
        except ValueError as e:
            return _j(422, {"error": str(e)})
    if route == "rules" and method == "GET":
        doc, etag = _read(svc)
        if doc is None:
            return _j(404, {"error": f"{svc.config_object} was not found in the config bucket"})
        cat = catalog()
        from .audit_detections import RULES as detection_rules
        cat["privileged_audit_rules"] = [
            {"id": rid, "name": title, "severity": severity, "technique": technique,
             "operations": sorted(operations)}
            for rid, title, severity, technique, operations, _ in detection_rules
        ]
        from .pa_catalog import CATALOG, priorities
        configured_priorities = priorities(svc.config_store)
        cat["privileged_access"] = [dict(zip(("id","name","cadence","scope","method"), row[:5]),
                                         priority=configured_priorities[row[0]]) for row in CATALOG]
        cat["default_region"] = getattr(getattr(svc, "ctx", None), "default_region", "") or ""
        cat["audit_alert_setup"] = getattr(svc, "audit_alerts_enabled", False)
        return _j(200, {"doc": doc, "etag": etag, "object": svc.config_object, "catalog": cat})
    if route in ("suppressions", "suppress", "resolve", "unsuppress", "reopen", "clear", "finding-ownership") and (method == "POST" or route == "suppressions"):
        return suppress_route(svc, route, payload, user, headers)
    if route == "code" and method == "POST":
        return code_download(str(payload.get("plugin") or "").strip(), svc)
    if route in ("status", "status-rule", "status-explain", "status-scan-errors"):
        from . import status
        try:
            if route == "status-scan-errors" and method == "GET":
                return _j(200, status.scan_errors(svc))
            doc, _ = _read(svc)
            if route == "status" and method == "GET":
                overview = status.overview(svc, doc)
                if os.environ.get("VALIDATOR_REPORT_BUCKET"):
                    from compass_finops.validator import read_report
                    try:
                        overview["validator"] = read_report()[0]
                    except Exception as exc:
                        overview["validator"] = {"readError": _why(exc)}
                overview["cis_scan"] = svc.store.get_json("overview/cis-scan.json")
                if getattr(svc, "audit_alerts_enabled", False):
                    from .audit_alerts import live_connector
                    try:
                        overview["connector"] = live_connector(svc)
                    except Exception:  # noqa: BLE001
                        log.warning("could not read live connector status", exc_info=True)
                        overview["connector"] = {**(overview["connector"] or {}), "unverified": True}
                return _j(200, overview)
            if route == "status-rule" and method == "POST":
                return _j(200, status.rule_detail(svc, doc, str(payload.get("id") or "").strip()))
            if route == "status-explain" and method == "POST":
                return _j(200, status.explain(svc, doc, str(payload.get("id") or "").strip()))
        except Exception as e:  # noqa: BLE001
            log.exception("status failed")
            return _j(502, {"error": f"could not read the status records: {_why(e)}"})
    if route == "run" and method == "POST" and payload.get("all"):
        doc, _ = _read(svc)
        if doc is None:
            return _j(404, {"error": "There are no saved rules to run."})
        if getattr(svc, "run_all", None) is None:
            return _j(501, {"error": "Running everything is not set up on this deployment (re-apply the stack)."})
        busy = _busy(svc)
        if busy:
            return _j(409, busy)
        try:
            svc.run_all()
        except Exception as e:  # noqa: BLE001
            log.exception("could not start the run")
            return _j(502, {"error": f"could not start the run: {_why(e)}"})
        audited = _log(svc, user, "run all", doc, doc, None, headers, extra={"scope": "all rules and alerts"})
        return _j(200, {"ok": True, "audited": audited, "note": "A full run has started. Results appear in Findings within a few minutes."})
    if route == "run" and method == "POST":
        wid = str(payload.get("watch_id") or "").strip()
        rid = wid or str(payload.get("rule_id") or "").strip()
        doc, _ = _read(svc)
        if wid:
            rule = next((w for w in ((doc or {}).get("change_tracking") or {}).get("watch", []) if w.get("id") == wid), None)
            if rule is not None and is_event_watch(rule):
                return _j(400, {"error": f"{wid} is an Events alert: it fires as the event happens, so there is nothing to scan."})
        else:
            rule = next((r for r in (doc or {}).get("rules", []) if r.get("id") == rid), None)
        if rule is None:
            return _j(404, {"error": f"{rid!r} is not in the saved rules. Save your changes first."})
        if rule.get("enabled", True) is False:
            return _j(400, {"error": f"{rid} is switched off."})
        if getattr(svc, "run_rule", None) is None:
            return _j(501, {"error": "Scanning a single rule is not set up on this deployment (re-apply the stack)."})
        busy = _busy(svc)
        if busy:
            return _j(409, busy)
        try:
            svc.run_rule(rid, watch=bool(wid))
        except Exception as e:  # noqa: BLE001
            log.exception("could not start the scan")
            return _j(502, {"error": f"could not start the scan: {_why(e)}"})
        audited = _log(svc, user, "run rule", doc, doc, None, headers, extra={"rule_id" if not wid else "alert_id": rid})
        return _j(200, {"ok": True, "audited": audited, "note": "The scan has started. New results appear in Findings within a few minutes."})
    if route == "custom" and method == "GET":
        store = getattr(svc, "custom_store", None)
        if store is None:
            return _j(200, {"enabled": False, "note": "Custom checks are not set up on this deployment (re-apply the stack)."})
        doc, _ = _read(svc)
        try:
            return _j(200, {"enabled": True, "files": custom.list_files(store, doc), "checks": (doc or {}).get("custom_checks") or []})
        except Exception as e:  # noqa: BLE001
            log.exception("could not list the custom bucket")
            return _j(502, {"error": f"could not read the custom bucket: {_why(e)}"})
    if route == "compartments" and method == "GET":
        if getattr(svc, "ctx", None) is None:
            return _j(501, {"error": "compartments are not available here"})
        try:
            from .compartments import CompartmentTree
            tree = CompartmentTree.load(svc.ctx)
        except Exception as e:  # noqa: BLE001
            log.exception("could not list compartments")
            return _j(502, {"error": f"could not list compartments: {_why(e)}"})
        items = sorted(tree.by_id.values(), key=lambda c: c.path.lower())
        return _j(200, {"root": tree.root_id, "compartments": [{"id": c.id, "name": c.name, "parent_id": c.parent_id, "path": c.path} for c in items]})
    if route == "custom-source" and method == "GET":
        file = dict(parse_qsl(parsed_url.query)).get("file")
        current, _ = _read(svc)
        pending = next((p for p in (current or {}).get("pending_custom_checks", []) if p["file"] == file), None)
        if not pending:
            return _j(404, {"error": "Submission no longer pending."})
        raw = svc.custom_store.get(file)
        if raw is None or custom.sha256_of(raw) != pending["sha256"]:
            return _j(409, {"error": "The file no longer matches the submitted digest."})
        return _j(200, {"code": raw.decode(), "sha256": pending["sha256"]})
    if route == "custom" and method == "POST":
        return _custom_change(svc, user, payload, headers)
    if route == "validate" and method == "POST":
        errs = check(payload.get("doc"))
        return _j(200, {"ok": not errs, "errors": errs})
    if route == "rules" and method == "PUT":
        doc, etag = payload.get("doc"), payload.get("etag")
        errs = check(doc)
        if errs:
            return _j(422, {"ok": False, "errors": errs})
        if not etag:
            return _j(400, {"error": "etag is required (reload the rules and try again)"})
        old, _ = _read(svc)
        saved_ids = {r["id"] for r in (old or {}).get("rules", []) if r["id"].startswith("CIS-") or r.get("plugin")}
        removed = sorted(saved_ids.difference(r["id"] for r in doc["rules"]))
        if removed:
            return _j(422, {"ok": False, "errors": [
                "Function and CIS rules can be disabled but cannot be deleted: " + ", ".join(removed)]})
        if doc.get("pending_custom_checks", []) != (old or {}).get("pending_custom_checks", []):
            return _j(403, {"error": "Use the custom-check review screen for pending submissions."})
        approved = (old or {}).get("custom_checks") or []
        if any(entry not in (doc.get("custom_checks") or []) for entry in approved):
            return _j(422, {"error": "Disable the function rule to stop running it. Its code must be retained."})
        previous_rules = {r["id"]: r for r in (old or {}).get("rules", [])}
        for rule in doc["rules"]:
            previous = previous_rules.get(rule["id"], {})
            events = list(previous.get("disable_events") or [])
            if rule.get("plugin") and rule.get("enabled") is False and previous.get("enabled") is not False:
                events.append({"at": datetime.now(timezone.utc).isoformat(), "by": user,
                               "reason": "Rule is disabled. Compass will not run this rule to update the finding."})
            if events:
                rule["disable_events"] = events
            else:
                rule.pop("disable_events", None)
        if any(entry not in approved for entry in doc.get("custom_checks") or []):
            return _j(403, {"error": "Authorize new or changed custom checks through the custom-check review screen."})
        # Validate the final document, including server-generated history.
        errs = check(doc)
        if errs:
            return _j(422, {"ok": False, "errors": errs})
        if not svc.config_store.put_if_match(svc.config_object, json.dumps(doc, indent=2) + "\n", etag):
            return _j(409, {"error": "someone else saved a newer version. Reload to see it, then re-apply your edit."})
        _, new_etag = _read(svc)
        audited = _log(svc, user, "save", old, doc, etag, headers)
        return _j(200, {"ok": True, "etag": new_etag, "audited": audited})
    if route == "customlog" and method == "GET":
        q = {k: v for k, v in (p.split("=", 1) for p in (urlparse(url or "").query or "").split("&") if "=" in p)}
        rid = re.sub(r"[^A-Za-z0-9_.\-]", "", unquote(q.get("rule", "")))
        if not rid:
            return _j(400, {"error": "rule is required"})
        try:
            from .pa_catalog import LEGACY_IDS
            ids = [rid, LEGACY_IDS[rid]] if rid in LEGACY_IDS else [rid]
            names = [n for key in ids for n in svc.store.list(f"runlog/{key}/") if n.endswith(".json")]
            names = sorted(names, key=lambda name: name.split("/", 2)[-1], reverse=True)[:12]
            with ThreadPoolExecutor(max_workers=6) as ex:
                recs = [r for r in ex.map(lambda n: svc.store.get_json(n), names) if isinstance(r, dict)]
        except Exception as e:  # noqa: BLE001
            return _j(502, {"error": f"could not read the run log: {_why(e)}"})
        recs.sort(key=lambda r: r.get("at", ""), reverse=True)
        return _j(200, {"rule": rid, "records": recs, "note": "" if recs else
                        "No run recorded yet. A record is written each time the scan reaches this rule; if you scanned and see nothing, the scan never reached your function (check Runs/Status for errors, and that the rule is on)."})
    if route == "audit" and method == "GET":
        q = dict(parse_qsl(parsed_url.query, keep_blank_values=True))
        try:
            n = max(1, min(200, int(q.get("limit", "50"))))
        except ValueError:
            n = 50
        return _j(200, _audit_list(svc, n, q.get("user", "").strip()[:320]))
    return _j(404, {"error": "unknown admin route"})
