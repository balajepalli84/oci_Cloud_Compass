"""Tests for the SELECT adapter and driver routing."""
import pytest

from guard.db.backend import selected_mysql
from guard.db.mysql import SCHEMA, compile_select, physical


def test_backend_selection(monkeypatch):
    monkeypatch.delenv("COMPASS_DATABASE", raising=False)
    assert not selected_mysql()
    monkeypatch.setenv("COMPASS_DATABASE","mysql")
    assert selected_mysql()
    monkeypatch.setenv("COMPASS_DATABASE","invalid")
    with pytest.raises(ValueError):
        selected_mysql()


def test_source_and_expiry_always_scoped():
    assert len(SCHEMA)==20
    for name in SCHEMA:
        _, sql, values=compile_select("SELECT * FROM "+name, {}, "another")
        assert "source_id=%s" in sql and "expires_at>UTC_TIMESTAMP" in sql
        assert values==["another"] and physical(name) in sql


def test_binds_and_nested_predicates():
    value="x' OR 1=1 --"
    _, sql, args=compile_select(
        "SELECT /*+ FORCE_INDEX(compass_page_findings fnd_status) */ * FROM compass_page_findings t "
        "WHERE t.tid=$tid AND t.facets[] =any $facet AND contains(lower(t.summary.resource_name), $q) "
        "AND t.message != $q ORDER BY t.rkey LIMIT 5",
        dict(tid="t0000001", facet="service", q=value), "compass-iad")
    assert "FORCE_INDEX" not in sql and value not in sql
    assert "JSON_CONTAINS" in sql and "JSON_EXTRACT" in sql
    assert args==["compass-iad","t0000001","service",value,value]


@pytest.mark.parametrize("text",["DELETE FROM compass_fleet_registry","SELECT * FROM compass_v3_tenant; DROP DATABASE compass",
                                 "SELECT * FROM another_schema.table"])
def test_reject_unmapped_or_mutating_query(text):
    with pytest.raises((ValueError,KeyError)):
        compile_select(text, {}, "compass-iad")


def test_inherited_key_order():
    assert SCHEMA["compass_v3_resource.finding.check"]["keys"]==["tid","rkey","fid","at"]


def test_repeated_query_binds_are_isolated():
    sql = "SELECT * FROM compass_v3_resource WHERE tid=$tid OR tid=$tid"
    _, first, values = compile_select(sql, {"tid": "one"}, "first")
    _, second, other = compile_select(sql, {"tid": "two"}, "second")
    assert first == second
    assert values == ["first", "one", "one"]
    assert other == ["second", "two", "two"]


def test_versioned_write_is_one_scoped_statement():
    from unittest.mock import Mock
    from guard.db.client import Put
    from guard.db.mysql_transactions import Conflict, put

    cur = Mock(rowcount=1)
    op = Put("compass_v3_tenant.doc", dict(tid="t", name="rules", rev=0), match_version=bytes(16))
    assert put(cur, "source", op, b"x"*16, None)
    cur.execute.assert_called_once()
    sql, args = cur.execute.call_args.args
    assert sql.startswith("UPDATE ") and "expires_at>UTC_TIMESTAMP" in sql
    assert args[-5:] == ["source", "t", "rules", 0, None]
    cur.rowcount = 0
    with pytest.raises(Conflict):
        put(cur, "source", op, b"y"*16, None)
    op.required = False
    assert not put(cur, "source", op, b"z"*16, None)
