"""Importing this package registers every NIST plugin and fills registry.CHECKS."""
from . import access, data, monitoring, network  # noqa: F401
from .registry import CHECKS  # noqa: F401
