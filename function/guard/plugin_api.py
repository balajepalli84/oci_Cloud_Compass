"""Public API for custom checks ("spokes"). This is all a plugin file needs to import.

    from guard.plugin_api import resource_check, scan_check, Violation

Two kinds of plugin:

  @resource_check(name, resource_types=[...])
      def check(resource, ctx): ...
    Called once per collected resource of the listed types. `resource` is the normalized dict the
    built-in rules see (see docs/RESOURCE_TYPES.md). Return None/[] when compliant, otherwise a
    Violation, a message string, a dict of Violation fields, or a list/generator of those. Return
    several violations (each with a distinct `check`) to run many checks in one function.

  @scan_check(name, scope="regional" | "tenancy", sharded=True)
      def scan(ctx): ...
    Called once per region and compartment shard (or once in the home region for scope="tenancy").
    It does its own API calls through ctx.client(...) over ctx.compartment_ids and returns Violations,
    so it can look at things no built-in collector covers and run any amount of logic.

A custom resource TYPE for the declarative JSON rules is a third option: subclass
guard.collectors.base.Collector, decorate it with @register, and it behaves like a built-in type.

Plugins run inside the scanner functions with the scanner's read-only permissions. An exception or
timeout in a plugin is caught, recorded as a scan error for that rule, and the rule's previous state is
kept (no false "resolved"); other rules are unaffected.
"""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .collectors.base import list_all as _list_all


@dataclass
class Violation:
    message: str
    resource_id: str | None = None        # required for scan checks; defaults to the checked resource
    resource_name: str | None = None
    compartment_id: str | None = None     # defaults to the checked resource's compartment
    severity: str | None = None           # overrides the rule's severity for this violation
    check: str | None = None              # sub-check id; makes findings distinct per (rule, resource, check)
    details: dict = field(default_factory=dict)


@dataclass
class ResourceCheckSpec:
    name: str
    fn: Callable
    resource_types: tuple[str, ...]
    settings_schema: dict | None = None
    description: str = ""
    kind: str = "resource"


@dataclass
class ScanCheckSpec:
    name: str
    fn: Callable
    scope: str = "regional"
    sharded: bool = True
    settings_schema: dict | None = None
    description: str = ""
    kind: str = "scan"
    custom: bool = False          # runs in the custom function (guard.custom), never in this process


RESOURCE_CHECKS: dict[str, ResourceCheckSpec] = {}
SCAN_CHECKS: dict[str, ScanCheckSpec] = {}


def all_plugins() -> dict[str, ResourceCheckSpec | ScanCheckSpec]:
    return {**RESOURCE_CHECKS, **SCAN_CHECKS}


def _claim(name: str) -> None:
    if name in RESOURCE_CHECKS or name in SCAN_CHECKS:
        raise ValueError(f"plugin name {name!r} is already registered")


def resource_check(name: str, resource_types: list[str], settings_schema: dict | None = None):
    def deco(fn):
        _claim(name)
        RESOURCE_CHECKS[name] = ResourceCheckSpec(
            name, fn, tuple(resource_types), settings_schema, (fn.__doc__ or "").strip())
        return fn
    return deco


def scan_check(name: str, scope: str = "regional", sharded: bool = True,
               settings_schema: dict | None = None):
    if scope not in ("regional", "tenancy"):
        raise ValueError("scope must be 'regional' or 'tenancy'")

    def deco(fn):
        _claim(name)
        SCAN_CHECKS[name] = ScanCheckSpec(
            name, fn, scope, sharded and scope == "regional", settings_schema, (fn.__doc__ or "").strip())
        return fn
    return deco


def unregister(name: str) -> None:
    RESOURCE_CHECKS.pop(name, None)
    SCAN_CHECKS.pop(name, None)


class PluginContext:
    """What a plugin gets besides the resource: settings, clients, scope and a clock."""

    def __init__(self, oci_ctx, region: str, tree, rule_id: str, settings: dict | None,
                 compartment_ids=(), deadline: float | None = None):
        self._oci = oci_ctx
        self.region = region
        self.tree = tree
        self.rule_id = rule_id
        self.settings: dict = dict(settings or {})
        self.compartment_ids: list[str] = list(compartment_ids)   # scan checks: this shard's in-scope compartments
        self.deadline = deadline
        self.cache: dict[Any, Any] = {}                           # free for the plugin; lives for one shard
        self.log = logging.getLogger(f"guard.plugin.{rule_id}")

    @property
    def tenancy_id(self) -> str:
        return self._oci.tenancy_id

    @property
    def home_region(self) -> str:
        return self._oci.home_region

    def subscribed_regions(self) -> list[str]:
        """Every region the tenancy is subscribed to (READY)."""
        return list(self._oci.subscribed_regions())

    def client(self, cls, region: str | None = None, **kwargs):
        """An OCI SDK client for this scan's region (or `region`), already authenticated and retrying."""
        return self._oci.client(cls, region or self.region, **kwargs)

    def list_all(self, fn, *args, **kwargs) -> list:
        """Paginate any OCI list call (list or .items responses)."""
        return _list_all(fn, *args, **kwargs)

    def compartment_path(self, compartment_id: str) -> str | None:
        c = self.tree.by_id.get(compartment_id)
        return c.path if c else None

    def time_remaining(self) -> float:
        return float("inf") if self.deadline is None else self.deadline - time.time()
