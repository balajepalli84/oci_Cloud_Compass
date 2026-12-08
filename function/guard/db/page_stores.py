"""Independent page read models. Source rows and their delivery receipt commit together."""
import logging
import math
import re
import time
import uuid

from borneo import Consistency, DeleteRequest, GetRequest, PutOption, PutRequest, TimeToLive

from .client import Put

FAMILIES = {"resource.finding": ("findings", ("fid",)), "resource.event": ("activity", ("rtime","eid")),
            "resource.change": ("changes", ("rtime","cid"))}


class PageStores:
    def __init__(self, db, prefix):
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,45}", prefix):
            raise ValueError("Invalid page table prefix")
        self.db = db
        self.tables = {db.table(name): (prefix+"_"+target, ("tid","rkey",*keys))
                       for name,(target,keys) in FAMILIES.items()}
        self.queue = db.table("resource.event")

    def receipt(self, ops):
        items = []
        for op in ops:
            if op.table in self.tables:
                key = {k:op.row[k] for k in self.tables[op.table][1]}
                items.append({"table":op.table,"key":key})
        if items:
            return Put(self.queue, {"tid":items[0]["key"]["tid"],"rkey":items[0]["key"]["rkey"],
                                    "rtime":0,"eid":uuid.uuid4().hex[:24],"service":"_compass_page_delivery","actor":{"items":items}})

    def copy_current(self, table, key):
        dest = self.tables[table][0]
        for _ in range(5):
            existing, version = self.db.get(dest,key)
            result = self.db.handle.get(GetRequest().set_table_name(table).set_key(key).set_consistency(Consistency.ABSOLUTE))
            row = result.get_value()
            if row is None or row == existing:
                return
            put = PutRequest().set_table_name(dest).set_value(row)
            expires = result.get_expiration_time()
            if expires:
                hours = max(1,math.floor((expires/1000-time.time())/3600))
                if expires/1000 <= time.time():
                    return
                put.set_ttl(TimeToLive.of_hours(hours))
            if version:
                put.set_option(PutOption.IF_VERSION).set_match_version(version)
            else:
                put.set_option(PutOption.IF_ABSENT)
            if self.db.handle.put(put).get_version() is not None:
                return
        raise RuntimeError("Page projection changed concurrently")

    def deliver(self, receipt):
        for item in receipt["actor"]["items"]:
            self.copy_current(item["table"],item["key"])
        key = {k:receipt[k] for k in ("tid","rkey","rtime","eid")}
        self.db.handle.delete(DeleteRequest().set_table_name(self.queue).set_key(key))

    def drain(self, tenant, limit=100):
        from .keys import tenant as tenant_key
        for row in self.db.query(f"SELECT * FROM {self.queue} WHERE tid = $tid AND service = '_compass_page_delivery' LIMIT {int(limit)}", {"tid":tenant_key(tenant)}):
            self.deliver(row)
