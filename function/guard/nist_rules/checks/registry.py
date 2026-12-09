"""Registers one built-in plugin per NIST rule and records which resource types it evaluates."""
from __future__ import annotations

from ...plugin_api import Violation, resource_check, scan_check
from ..catalog import CATALOG, plugin_name

CHECKS: dict[str, tuple[str, ...] | None] = {}   # rule key -> resource types, or None for a scan check
OPEN_TO_WORLD = {"0.0.0.0/0", "::/0"}


def _claim(key: str, types: tuple[str, ...] | None) -> None:
    if key not in CATALOG:
        raise ValueError(f"NIST rule {key} is not in catalog.json")
    if key in CHECKS:
        raise ValueError(f"NIST rule {key} already has a check")
    CHECKS[key] = types


def resource(key: str, *resource_types: str):
    """fn(resource, ctx) -> Violation(s), once per collected resource of the listed types."""
    def deco(fn):
        _claim(key, tuple(resource_types))
        return resource_check(plugin_name(key), list(resource_types))(fn)
    return deco


def scan(key: str, scope: str = "regional", sharded: bool = False):
    """fn(ctx) -> Violation(s), once per region (or per region and compartment batch when sharded), or once
    for the tenancy in the home region (scope="tenancy")."""
    def deco(fn):
        _claim(key, None)
        return scan_check(plugin_name(key), scope=scope, sharded=sharded)(fn)
    return deco


def setting(ctx, key: str, name: str):
    """A rule setting: the admin's value from the rule (ctx.settings), else the catalog default."""
    value = (getattr(ctx, "settings", None) or {}).get(name)
    return CATALOG[key].get("settings", {}).get(name) if value is None else value


__all__ = ["CHECKS", "OPEN_TO_WORLD", "Violation", "resource", "scan", "setting"]
