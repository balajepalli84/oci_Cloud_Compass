"""Seed the config table for a fresh Resource Manager deployment."""

import json
import os

from .context import OciContext
from .nosql_store import NoSqlStore
from .ruleset import validate


def initialize(config, payload):
    rules = payload.get("rules")
    deployment = payload.get("deployment")
    if not isinstance(rules, dict) or not isinstance(deployment, dict):
        raise ValueError("Expected rules and deployment documents")
    errors = validate(rules)
    if errors:
        raise ValueError("Invalid starter rules: " + "; ".join(errors))

    if not config.put_new("rules.json", json.dumps(rules)):
        from .nist_rules.upgrade import install
        install(config)
    if config.get_json("deployment.json") != deployment:
        config.put_json("deployment.json", deployment)
    return {"initialized": True}


def handle(payload):
    config = NoSqlStore(
        OciContext.from_env(),
        os.environ["CONFIG_TABLE"],
        compartment_id=os.environ["DATA_COMPARTMENT"],
        versions=True,
    )
    return initialize(config, payload)
