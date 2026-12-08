"""Importing this package registers one plugin per CIS control (see registry.CHECKS)."""
from . import assets, compute_storage, identity, monitoring, network  # noqa: F401  (registration side effect)
from .registry import CHECKS

__all__ = ["CHECKS"]
