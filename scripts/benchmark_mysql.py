"""Compare a prior mysql.py with the working tree over one pinned local MySQL tunnel."""
import importlib.util
import json
import statistics
import sys
import time
from pathlib import Path

import pymysql
from guard.db import mysql
from guard.db.client import Put


def measure(label, operation, rounds, repeat=1):
    samples = [[], []]
    for i in range(rounds + 1):
        outputs = [None, None]
        for index in ([0, 1] if i % 2 else [1, 0]):
            start = time.perf_counter_ns()
            for _ in range(repeat):
                outputs[index] = operation(index)
            if i:
                samples[index].append((time.perf_counter_ns()-start) / (repeat * 1e6))
        if outputs[0] != outputs[1]:
            raise RuntimeError(f"{label} returned different results")
    result = {"case": label, "pairs": rounds, "calls_per_sample": repeat}
    for name, values in zip(("before", "after"), samples):
        result[name+"_median_ms"] = round(statistics.median(values), 6)
        result[name+"_p95_ms"] = round(statistics.quantiles(values, n=20, method="inclusive")[18], 6)
    print(json.dumps(result), flush=True)


def main():
    rounds = int(sys.argv[2]) if len(sys.argv) > 2 else 20
    path = Path(sys.argv[1]).resolve()
    spec = importlib.util.spec_from_file_location("guard.db.previous_mysql", path)
    before = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(before)
    modules = [before, mysql]
    sql = ("SELECT t.rkey,t.fid,t.sev_rank,t.last_seen FROM compass_page_findings t "
           "WHERE t.tid=$tid AND t.status=$status "
           "ORDER BY t.sev_rank DESC,t.last_seen DESC,t.rkey DESC,t.fid DESC LIMIT 51")
    binds = dict(tid="t0000001", status="OPEN")
    measure("compile", lambda i: modules[i].compile_select(sql, binds, "compass-iad"), 30, 1000)
    with pymysql.connect(host="127.0.0.1", port=13306, database="compass",
                         user="compassadmin", password=input().strip(), ssl=mysql.tls_context(),
                         autocommit=True, read_timeout=30) as conn:
        dbs = [m.MySQL("compass_v3", lambda: conn, "compass-iad") for m in modules]
        conn.begin()
        try:
            rows = dbs[0].query(sql, binds)
            assert len(rows) == 51
            key = {k: rows[0][k] for k in ("rkey","fid")}
            key["tid"] = binds["tid"]
            measure("point_read", lambda i: dbs[i].get("compass_page_findings", key), rounds)
            measure("findings_page", lambda i: dbs[i].query(sql, binds), rounds)
        finally:
            conn.rollback()
        # Session-scoped table shadows the production table. No persistent DML.
        with conn.cursor() as cur:
            cur.execute("SHOW CREATE TABLE compass_v2_findings")
            ddl = cur.fetchone()[1]
            if not ddl.startswith("CREATE TABLE "):
                raise ValueError("Unexpected MySQL definition")
            cur.execute(ddl.replace("CREATE TABLE ", "CREATE TEMPORARY TABLE ", 1))
        for db in dbs:
            db.source = "benchmark"
        row = dict(docid="benchmark", segment=0, content="a"*65536)
        table = "compass_v2_findings"
        key = dict(docid="benchmark", segment=0)
        assert dbs[0].write([Put(table,row)])
        def update(i):
            _, version = dbs[i].get(table,key)
            if not dbs[i].write([Put(table,row,match_version=version)]):
                raise RuntimeError("Conditional update rejected")
            return True
        measure("read_update_64KiB", update, rounds)
        assert dbs[1].get(table,key)[0]["content"] == row["content"]


if __name__=="__main__":
    main()
