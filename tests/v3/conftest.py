"""v3 data-layer fixtures. Store tests need a local Oracle NoSQL proxy (scripts/local_nosql.sh) and
COMPASS_NOSQL_ENDPOINT, e.g. http://localhost:8080. Without it they are skipped; the pure tests still run."""
import os
import secrets
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "function"))


@pytest.fixture(scope="session")
def db():
    endpoint = os.environ.get("COMPASS_NOSQL_ENDPOINT")
    if not endpoint:
        pytest.skip("COMPASS_NOSQL_ENDPOINT is not set")
    from guard.db import connect, schema
    store = connect(f"t{secrets.token_hex(3)}", endpoint=endpoint)
    schema.create(store)
    yield store
    for statement in schema.drop_statements(store.prefix):
        store.execute_ddl(statement)


@pytest.fixture(scope="session")
def repos(db):
    from guard.db import repos as build
    return build(db)


@pytest.fixture(autouse=True)
def fresh_viewer_cache():
    """The legacy viewer caches history records by object name; tests reuse names, so start each test empty."""
    from guard import viewer
    viewer._rec_cache.clear()
