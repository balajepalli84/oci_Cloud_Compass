"""Registers one built-in plugin per CIS control and records which resource type it evaluates."""
from __future__ import annotations

from ...plugin_api import Violation, resource_check, scan_check
from ..catalog import CATALOG, plugin_name

CHECKS: dict[str, str | None] = {}      # control -> resource type, or None for a tenancy/regional scan check
OPEN_TO_WORLD = {"0.0.0.0/0", "::/0"}


def _claim(control: str, resource_type: str | None) -> None:
    if control not in CATALOG:
        raise ValueError(f"unknown CIS control {control}")
    if control in CHECKS:
        raise ValueError(f"CIS {control} already has a check")
    CHECKS[control] = resource_type


def resource(control: str, resource_type: str):
    """fn(resource, ctx) -> Violation(s) for one collected resource."""
    def deco(fn):
        _claim(control, resource_type)
        return resource_check(plugin_name(control), [resource_type])(fn)
    return deco


def scan(control: str, scope: str = "tenancy"):
    """fn(ctx) -> Violation(s), once for the tenancy or once per region."""
    def deco(fn):
        _claim(control, None)
        return scan_check(plugin_name(control), scope=scope, sharded=False)(fn)
    return deco


__all__ = ["CHECKS", "OPEN_TO_WORLD", "Violation", "resource", "scan"]
