"""Cloud Compass v3 data layer: typed, multi-tenant NoSQL tables (docs/DESIGN_V3.md).

    schema.json / schema.py   table and index definitions (also used by terraform/nosql_v3.tf)
    keys.py                   hashing, time and facet helpers (pure)
    client.py                 the only module that talks to the Oracle NoSQL SDK
    paging.py                 stateless keyset paging with signed cursors
    resources.py              resource parent rows
    findings.py               findings and their per-scan checks
    timeline.py               newest-first lists shared by activity.py and changes.py
    activity.py, changes.py   Audit events and configuration changes
    docs.py                   tenant documents with optimistic locking and revisions

Every repository method takes the tenant id first. The API layer derives it from the signed-in session.
"""
from __future__ import annotations

from dataclasses import dataclass

from .activity import Activity
from .changes import Changes
from .client import Db, connect
from .docs import Docs
from .findings import Findings
from .resources import Resources


@dataclass(frozen=True)
class Repos:
    resources: Resources
    findings: Findings
    activity: Activity
    changes: Changes
    docs: Docs


def repos(db: Db) -> Repos:
    return Repos(Resources(db), Findings(db), Activity(db), Changes(db), Docs(db))


__all__ = ["Db", "Repos", "connect", "repos"]
