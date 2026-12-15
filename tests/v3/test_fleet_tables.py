"""Exercise the deployed fleet schemas and the history query on the NoSQL proxy."""
import re
from pathlib import Path

from borneo import PutRequest


def test_fleet_ddl_and_history(db):
    terraform = (Path(__file__).resolve().parents[2]/"terraform/fleet.tf").read_text()
    defs = dict(re.findall(r'^\s*(registry|runs|daily)\s*=\s*"([^"]+)"',terraform,re.M))
    assert set(defs)=={"registry","runs","daily"}
    try:
        for name, columns in defs.items():
            ttl = "" if name=="registry" else " USING TTL 90 DAYS"
            db.execute_ddl(f"CREATE TABLE {db.prefix}_fleet_{name} ({columns}){ttl}")
        table = db.prefix+"_fleet_runs"
        db.handle.put(PutRequest().set_table_name(table).set_value(
            {"sid":"abc","source":"example","run":"20261214T020000Z-1234","checksum":"ab","received":"now",
             "report":{"state":"Complete","planned":2,"completed":2}}))
        from guard.fleet_master import FleetStore
        from unittest.mock import patch
        class Proxy(FleetStore):
            def query(self, request):
                # The production SDK binds identical variables over the regional OCI API.
                from borneo import PrepareRequest, QueryRequest
                stmt = db.handle.prepare(PrepareRequest().set_statement(request.statement)).get_prepared_statement()
                for key,v in request.variables.items():
                    stmt.set_variable(key,v)
                req=QueryRequest().set_prepared_statement(stmt)
                while True:
                    yield from db.handle.query(req).get_results()
                    if req.is_done():
                        break
        proxy=Proxy.__new__(Proxy)
        proxy.compartment="test"
        proxy.prefix=db.prefix+"_fleet"
        with patch("guard.fleet.digest",return_value="abc"):
            row,=proxy.history("example","2026-12-14")
        assert row["state"]=="Complete" and row["planned"]==2
    finally:
        for name in defs:
            db.execute_ddl(f"DROP TABLE IF EXISTS {db.prefix}_fleet_{name}")
