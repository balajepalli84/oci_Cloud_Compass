import io
import json
import logging
import os

from fdk import response

from guard.runtime import handle

log = logging.getLogger("guard")


def handler(ctx, data: io.BytesIO = None):
    try:
        if os.getenv("FN_ROLE") == "fleet_ingest":
            from guard.context import OciContext
            from guard.fleet_delivery import ingest
            status, result = ingest(OciContext.from_env(), ctx.Method(), ctx.HTTPHeaders() or {},
                                    data.getvalue() if data else b"")
            return response.Response(ctx, response_data=json.dumps(result), status_code=status,
                                     headers={"Content-Type": "application/json", "Cache-Control": "no-store"})
        if os.getenv("FN_ROLE") == "fleet_export":
            from guard.fleet_delivery import drain
            from guard.runtime import _services
            return response.Response(ctx, response_data=json.dumps(drain(_services("fleet_export"))),
                                     headers={"Content-Type": "application/json"})
        if os.environ.get("FN_ROLE") in ("api", "admin"):   # HTTP request from API Gateway: viewer or admin API
            from guard.runtime import handle_api
            try:
                hdrs = dict(ctx.Headers())
                # Prefer the original gateway headers to the merged Fn transport headers.
                hdrs.update({k.lower(): v for k, v in (ctx.HTTPHeaders() or {}).items()})
            except Exception:  # noqa: BLE001
                hdrs = {}
            from guard.http_identity import authenticate
            method, url = ctx.Method(), ctx.RequestURL()
            status, hdrs = authenticate(method, url, hdrs)
            if status != 200:
                return response.Response(ctx, response_data="", status_code=status,
                                         headers={"Cache-Control": "no-store"})
            body = data.getvalue() if data else b""
            status, ctype, body = handle_api(method, url, hdrs, body)
            return response.Response(ctx, response_data=body, status_code=status,
                                     headers={"Content-Type": ctype, "Cache-Control": "no-store",
                                              "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
                                              "Content-Security-Policy": "frame-ancestors 'none'; object-src 'none'; base-uri 'self'",
                                              "Strict-Transport-Security": "max-age=31536000"})
        raw = data.getvalue() if data else b""
        try:
            payload = json.loads(raw) if raw.strip() else {}
        except ValueError:
            payload = {}
        # Connector Hub delivers a JSON list of log entries; the other roles take an object.
        if os.environ.get("FN_ROLE") == "finops_cache":
            from compass_finops.func import handler as cache_handler
            return cache_handler(ctx, io.BytesIO(raw))
        if os.environ.get("FN_ROLE") == "cache_validator":
            from compass_finops.validator import validate
            result = validate()
        elif os.environ.get("FN_ROLE") == "focus_ingest":
            from compass_finops.func import poll_reports
            result = poll_reports(probe=isinstance(payload, dict) and payload.get("operation") == "probe-focus")
        elif os.environ.get("FN_ROLE") == "deployment_bootstrap":
            from guard.deployment_bootstrap import handle as bootstrap_deployment
            result = bootstrap_deployment(payload if isinstance(payload, dict) else {})
        else:
            result = handle(payload if isinstance(payload, (dict, list)) else {})
        return response.Response(ctx, response_data=json.dumps(result, default=str),
                                 headers={"Content-Type": "application/json"})
    except Exception:
        log.exception("invocation failed")
        raise  # a non-2xx lets Functions retry detached invocations
    finally:
        # Linux reports the process high-water mark in KiB, including previous warm calls.
        try:
            import resource
            log.info("function_memory role=%s process_peak_mib=%.1f", os.environ.get("FN_ROLE"),
                     resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024)
        except (ImportError, OSError):
            pass
