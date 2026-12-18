"""Schema mapping and parameterized SQL for the fixed repository dialect."""
import json
import re
from functools import lru_cache
from pathlib import Path

SCHEMA = json.loads(Path(__file__).with_name("mysql_schema.json").read_text())


def physical(name):
    if name not in SCHEMA:
        raise ValueError("Unknown Compass table")
    return name.replace(".", "_")


def quoted(columns):
    return ",".join("`" + col + "`" for col in columns)


def decode(meta, row):
    for name in meta["structured"]:
        if isinstance(row.get(name), (bytes, str)):
            row[name] = json.loads(row[name])
    return row


@lru_cache(maxsize=len(SCHEMA))
def upsert_sql(table):
    meta = SCHEMA[table]
    columns = ["source_id", "write_version", "expires_at", *meta["columns"]]
    updates = ",".join(f"`{k}`=incoming.`{k}`" for k in columns[1:] if k not in meta["keys"])
    params = ",".join(["%s"] * len(columns))
    return (f"INSERT INTO {physical(table)} ({quoted(columns)}) VALUES ({params}) "
            f"AS incoming ON DUPLICATE KEY UPDATE {updates}")


@lru_cache(maxsize=len(SCHEMA))
def conditional_update_sql(table):
    meta = SCHEMA[table]
    columns = ["write_version", "expires_at", *meta["columns"]]
    assignments = ",".join(f"`{k}`=%s" for k in columns if k not in meta["keys"])
    keys = " AND ".join(f"`{k}`=%s" for k in meta["keys"])
    return (f"UPDATE {physical(table)} SET {assignments} WHERE source_id=%s AND {keys} "
            "AND write_version <=> %s AND (expires_at IS NULL OR expires_at>UTC_TIMESTAMP(6))")


@lru_cache(maxsize=256)
def _plan(sql):
    """Compile the fixed SELECT dialect emitted by Compass repositories. Never accept user SQL."""
    sql = re.sub(r"/\*\+[^*]*\*/", "", sql).strip()
    match = re.fullmatch(r"SELECT\s+(.+?)\s+FROM\s+([\w.]+)(?:\s+t)?(\s+WHERE\s+.+)?",
                         sql, re.DOTALL)
    if not match or any(x in sql for x in (";", "--", "#", "/*", "`", "%")):
        raise ValueError("Unsupported repository query")
    projection, name, tail = match.groups()
    meta = SCHEMA[name]
    # Scope every projection, including unqualified legacy SELECTs, before filtering.
    scoped = (f"(SELECT {quoted(meta['columns'])} FROM {physical(name)} WHERE source_id=%s "
              "AND (expires_at IS NULL OR expires_at>UTC_TIMESTAMP(6))) t")
    text = projection + " FROM " + scoped + (tail or "")
    text = re.sub(r"t\.(summary|report|actor|record)\.(\w+)",
                  r"JSON_UNQUOTE(JSON_EXTRACT(t.\1,'$.\2'))", text)
    text = re.sub(r"parse_json\(t.content\).metadata\.(\w+)",
                  r"JSON_UNQUOTE(JSON_EXTRACT(IF(JSON_VALID(t.content),t.content,NULL),'$.metadata.\1'))", text)
    text = re.sub(r"t\.(facets|resourcekeys)\[\]\s*=any\s*(\$\w+)",
                  r"JSON_CONTAINS(t.\1,JSON_QUOTE(\2))", text)
    text = re.sub(r"starts_with\(([\w.]+),\s*(\$\w+)\)", r"(LOCATE(\2,\1)=1)", text)
    text = re.sub(r"contains\(lower\((.*?)\),\s*(\$\w+)\)", r"(LOCATE(\2,LOWER(\1))>0)", text)
    names = []

    def bind(m):
        names.append(m.group(1))
        return "%s"

    statement = "SELECT " + re.sub(r"\$(\w+)", bind, text)
    return name, statement, tuple(names)


def compile_select(sql, binds, source):
    """Only the statement shape is cached. Bind fresh values for every execution."""
    name, statement, names = _plan(sql)
    return name, statement, [source, *(binds[key] for key in names)]
