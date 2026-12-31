"""Central NoSQL receipt, cycle selection and read API."""
import os
from heapq import nlargest
from operator import itemgetter
from datetime import date, timedelta, timezone, datetime
from urllib.parse import urlsplit

from . import fleet


class Conflict(ValueError):
    pass


class FleetStore:
    def __init__(self, ctx):
        import oci
        from .db.backend import selected_mysql
        if selected_mysql():
            from .db.mysql_rows import Rows
            self.client = Rows()
        else:
            self.client = ctx.client(oci.nosql.NosqlClient)
        self.prefix = os.environ["FLEET_PREFIX"]
        self.compartment = os.environ["DATA_COMPARTMENT"]

    def get(self, table, **keys):
        import oci
        if "source" in keys:
            keys["sid"] = fleet.digest(keys.pop("source"))[:24]
        try:
            res = self.client.get_row(self.prefix+"_"+table, [f"{k}:{v}" for k,v in keys.items()],
                                      compartment_id=self.compartment, consistency="ABSOLUTE")
        except oci.exceptions.ServiceError as e:
            if e.status == 404 and e.code in ("NotFound","RowNotFound"):
                return {}, None
            raise
        return res.data.value or {}, res.headers.get("etag")

    def save(self, table, row, tag=None):
        import oci
        if table in ("daily","runs"):
            row = {**row,"sid":fleet.digest(row["source"])[:24]}
        details = oci.nosql.models.UpdateRowDetails(compartment_id=self.compartment, value=row,
                                                    option="IF_PRESENT" if tag else "IF_ABSENT")
        try:
            res = self.client.update_row(self.prefix+"_"+table, details, **({"if_match":tag} if tag else {}))
            return res.status in (200,201) and bool(res.data.version)
        except oci.exceptions.ServiceError as e:
            if e.status in (409,412):
                return False
            raise

    def history(self, source, cycle):
        from oci.nosql.models import QueryDetails
        sql = (f"DECLARE $sid STRING; $until STRING; SELECT t.run,t.report.state AS state,"
               f"t.received,t.report.planned AS planned,t.report.completed AS completed FROM {self.prefix}_runs t "
               "WHERE t.sid = $sid AND t.run < $until")
        until = (date.fromisoformat(cycle)+timedelta(days=1)).strftime("%Y%m%d")
        req = QueryDetails(compartment_id=self.compartment,statement=sql,consistency="ABSOLUTE",
                           variables={"$sid":fleet.digest(source)[:24],"$until":until})
        # The OCI REST query API supports the shard filter but rejects ORDER BY.
        return nlargest(32, self.query(req), key=itemgetter("run"))

    def rows(self, table, cycle=None):
        from oci.nosql.models import QueryDetails
        where = " WHERE t.cycle = $cycle" if cycle else ""
        sql = ("DECLARE $cycle STRING; " if cycle else "") + f"SELECT * FROM {self.prefix}_{table} t" + where
        request = QueryDetails(compartment_id=self.compartment, statement=sql, consistency="ABSOLUTE",
                               variables={"$cycle":cycle} if cycle else {})
        yield from self.query(request)

    def query(self, request):
        page = None
        while True:
            res = self.client.query(request, **({"page":page} if page else {}))
            yield from res.data.items
            page = res.headers.get("opc-next-page")
            if not page:
                break


def accept(db, publisher, report):
    roster, _ = db.get("registry", publisher=publisher)
    if not roster or roster["source"] != report.get("tenancy") or not roster["info"].get("enabled"):
        raise PermissionError("Publisher is not enrolled for this tenancy")
    fleet.validate(report)
    cycle, source, run = report["cycle"], report["tenancy"], report["run"]
    if not roster["info"].get("start","") <= cycle < (roster["info"].get("end") or "9999-12-31"):
        raise PermissionError("Source was not enrolled for this cycle")
    if not (fleet.now().date()-timedelta(days=7) <= date.fromisoformat(cycle) <= fleet.now().date()):
        raise ValueError("Report outside seven-day delivery window")
    checksum = fleet.digest(report)
    keys = {"source":source,"run":run}
    stored, _ = db.get("runs", **keys)
    if not stored:
        receipt = {**keys, "checksum":checksum, "report":report, "received":fleet.now().isoformat()}
        if db.save("runs", receipt):
            stored = receipt
        else:
            stored, _ = db.get("runs", **keys)
    if stored.get("checksum") != checksum:
        raise Conflict("Run already exists with another payload")
    counts = {s:sum(r["open"] for r in report["rules"] if r["severity"] == s) for s in fleet.SEVERITIES}
    snapshot = {"run":run,"state":report["state"],"planned":report["planned"],"completed":report["completed"],
                "received":stored["received"],"counts":counts}
    keys = {"source":source,"cycle":cycle}
    for _ in range(8):
        old, tag = db.get("daily", **keys)
        latest = old.get("latest") or {}
        complete = old.get("complete") or {}
        new_latest = snapshot if run > latest.get("run","") else latest
        new_complete = snapshot if report["state"] == "Complete" and run > complete.get("run","") else complete
        if new_latest == latest and new_complete == complete:
            break
        if db.save("daily", {**keys,"latest":new_latest,"complete":new_complete}, tag):
            break
    else:
        raise RuntimeError("Fleet projection busy, retry delivery")
    return {"run":run,"digest":checksum,"status":"published"}


def serve(db, route, query):
    cycle = query.get("cycle", fleet.now().date().isoformat())
    try:
        day = date.fromisoformat(cycle)
        if day.isoformat() != cycle:
            raise ValueError()
    except ValueError:
        return 400, {"error":"Expected a YYYY-MM-DD UTC cycle"}
    if route == "fleet-history":
        return 200, {"runs":db.history(query.get("source",""),cycle)}
    if route == "fleet-trend":
        from concurrent.futures import ThreadPoolExecutor
        if query.get("days","7") not in ("7","30"):
            return 400, {"error":"Select 7 or 30 days"}
        roster = list(db.rows("registry"))
        days = int(query.get("days", "7"))
        grouped = None
        from .db.backend import selected_mysql
        if selected_mysql() and isinstance(db, FleetStore):
            # One range over (source_id, cycle, sid) instead of one connection
            # per thread and a separate query for every day in the chart.
            from oci.nosql.models import QueryDetails
            start = (day - timedelta(days=days - 1)).isoformat()
            request = QueryDetails(
                compartment_id=db.compartment,
                statement=f"SELECT t.cycle,t.source,t.complete FROM {db.prefix}_daily t "
                          "WHERE t.cycle >= $start AND t.cycle <= $end",
                variables={"$start": start, "$end": cycle}, consistency="ABSOLUTE")
            grouped = {}
            for row in db.query(request):
                if row.get("complete"):
                    grouped.setdefault(row["cycle"], []).append(row)
        def totals(offset):
            stamp = (day-timedelta(days=offset)).isoformat()
            expected = {r["source"] for r in roster if r["info"].get("start","") <= stamp < (r["info"].get("end") or "9999-12-31")}
            daily = db.rows("daily",stamp) if grouped is None else grouped.get(stamp, ())
            observed = [r["complete"] for r in daily if r["source"] in expected and r.get("complete")]
            return {"cycle":stamp,"expected":len(expected),"reported":len(observed),
                    "critical":sum(r["counts"]["CRITICAL"] for r in observed),
                    "high":sum(r["counts"]["HIGH"] for r in observed)}
        if grouped is not None:
            return 200, {"days":list(map(totals, range(days)))}
        with ThreadPoolExecutor(max_workers=3) as pool:
            return 200, {"days":list(pool.map(totals, range(days)))}
    if route == "fleet-run":
        run = query.get("run","")
        if not fleet.RUN.fullmatch(run):
            return 400, {"error":"Invalid run"}
        row, _ = db.get("runs", source=query.get("source",""), run=run)
        return (200,row["report"]) if row else (404,{"error":"Run not found"})
    if route == "fleet-rules":
        from concurrent.futures import ThreadPoolExecutor
        after = query.get("after","")
        daily = sorted((r for r in db.rows("daily",cycle) if r["source"] > after and r.get("complete")),
                       key=lambda r:r["source"])
        def facts(r):
            row, _ = db.get("runs", source=r["source"], run=r["complete"]["run"])
            return {"source":r["source"], "run":r["complete"]["run"], "rules":row["report"]["rules"]}
        with ThreadPoolExecutor(max_workers=4) as pool:
            items = list(pool.map(facts, daily[:8]))
        return 200, {"items":items,"after":items[-1]["source"] if len(daily)>8 else None}
    if route != "fleet-overview":
        return 404, {"error":"Unknown fleet route"}
    rows = {r["source"]:r for r in db.rows("daily",cycle)}
    result = []
    for r in db.rows("registry"):
        info = r["info"]
        if not info.get("start","") <= cycle < (info.get("end") or "9999-12-31"):
            continue
        daily = rows.get(r["source"], {})
        latest = daily.get("latest") or {}
        complete = daily.get("complete") or {}
        due = datetime.combine(day+timedelta(days=1), datetime.min.time(), timezone.utc)+timedelta(hours=info.get("grace_hours",6))
        url = info.get("portal","")
        parsed = urlsplit(url)
        result.append({"source":r["source"], "name":info["name"],"owner":info.get("owner",""),
                       "environment":info.get("environment",""),"portal":url if parsed.scheme=="https" and parsed.hostname and not parsed.username and not parsed.password else "",
                       "state":latest.get("state", "Missing" if fleet.now()>=due else "Pending"),
                       "latest":latest,"complete":complete,"due":due.isoformat()})
    return 200, {"cycle":cycle,"tenancies":sorted(result,key=lambda x:x["name"].lower())}
