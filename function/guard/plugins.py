"""Plugin discovery and execution.

Plugin files are loaded from, in order:
  guard/builtin_plugins/   shipped with the framework (required_tags, ...)
  <function>/plugins/      the customer's folder, baked into the image (override with PLUGINS_DIR)
Files starting with "_" are ignored. A file that fails to import is reported (and any rule that names
a plugin from it fails validation with that reason) but never stops other plugins or scans.
"""
from __future__ import annotations

import importlib.util
import logging
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout

from .plugin_api import (PluginContext, ResourceCheckSpec, ScanCheckSpec, Violation,  # noqa: F401
                         all_plugins)

log = logging.getLogger("guard.plugins")

_HERE = os.path.dirname(os.path.abspath(__file__))
BUILTIN_DIR = os.path.join(_HERE, "builtin_plugins")
DEFAULT_CUSTOM_DIR = os.path.join(os.path.dirname(_HERE), "plugins")

_loaded: set[str] = set()
LOAD_ERRORS: dict[str, str] = {}
_lock = threading.Lock()


def plugin_dirs(extra: list[str] | None = None) -> list[str]:
    custom = os.environ.get("PLUGINS_DIR") or DEFAULT_CUSTOM_DIR
    return [BUILTIN_DIR, custom, *(extra or [])]


def load_all(extra_dirs: list[str] | None = None) -> dict[str, str]:
    """Import every plugin file once. Returns {file: error} for files that failed."""
    with _lock:
        for d in plugin_dirs(extra_dirs):
            if not os.path.isdir(d):
                continue
            for fn in sorted(os.listdir(d)):
                path = os.path.abspath(os.path.join(d, fn))
                if not fn.endswith(".py") or fn.startswith("_") or path in _loaded:
                    continue
                _loaded.add(path)
                name = f"guard_plugins.{os.path.splitext(fn)[0]}_{abs(hash(path)) % 10**6}"
                try:
                    spec = importlib.util.spec_from_file_location(name, path)
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    LOAD_ERRORS.pop(path, None)
                except Exception as e:  # noqa: BLE001 - isolate customer code
                    LOAD_ERRORS[path] = f"{type(e).__name__}: {e}"
                    log.exception("plugin %s failed to import", path)
        return dict(LOAD_ERRORS)


def load_error_text() -> str:
    return "; ".join(f"{os.path.basename(p)}: {e}" for p, e in LOAD_ERRORS.items())


def normalize(result) -> list[Violation]:
    """Accept None/False, True, str, dict, Violation or any iterable of those."""
    if result is None or result is False:
        return []
    if isinstance(result, (str, dict, Violation)) or result is True:
        items = [result]
    elif hasattr(result, "__iter__"):
        items = list(result)
    else:
        raise TypeError(f"plugin returned {type(result).__name__}; expected Violation, str, dict or a list of them")
    out: list[Violation] = []
    for it in items:
        if it is None or it is False:
            continue
        if it is True:
            out.append(Violation("check failed"))
        elif isinstance(it, str):
            out.append(Violation(it))
        elif isinstance(it, Violation):
            out.append(it)
        elif isinstance(it, dict):
            out.append(Violation(**it))
        else:
            raise TypeError(f"plugin yielded {type(it).__name__}; expected Violation, str or dict")
    return out


def run_resource_check(spec: ResourceCheckSpec, resource: dict, ctx: PluginContext) -> list[Violation]:
    if ctx.time_remaining() <= 0:
        raise TimeoutError("time budget exhausted before this resource was checked")
    return normalize(spec.fn(resource, ctx))


def run_scan_check(spec: ScanCheckSpec, ctx: PluginContext) -> list[Violation]:
    """Run a scan check with a hard wall-clock limit so a stuck plugin cannot eat the whole invocation."""
    remaining = ctx.time_remaining()
    if remaining <= 0:
        raise TimeoutError("time budget exhausted before the plugin started")
    ex = ThreadPoolExecutor(max_workers=1)
    try:
        fut = ex.submit(lambda: normalize(spec.fn(ctx)))
        try:
            return fut.result(timeout=None if remaining == float("inf") else remaining)
        except FutureTimeout:
            raise TimeoutError(f"plugin {spec.name!r} exceeded the time budget") from None
    finally:
        ex.shutdown(wait=False, cancel_futures=True)


def describe(spec) -> str:
    if spec.kind == "resource":
        return f"resource_check  types={','.join(spec.resource_types)}"
    return f"scan_check  scope={spec.scope} sharded={spec.sharded}"


__all__ = ["load_all", "normalize", "run_resource_check", "run_scan_check", "all_plugins", "describe",
           "LOAD_ERRORS", "load_error_text"]
