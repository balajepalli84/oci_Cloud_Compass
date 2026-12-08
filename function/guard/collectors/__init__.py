"""Importing this package registers every collector in REGISTRY."""
from . import cis_resources, compute, containers, database, identity, network, security, storage  # noqa: F401
from .base import REGISTRY, Collector  # noqa: F401
