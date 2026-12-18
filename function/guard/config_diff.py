"""Describe configuration edits for the administrative audit log."""
from __future__ import annotations

import json


def _short(v, limit: int = 600):
    t = json.dumps(v, default=str)
    return v if len(t) <= limit else t[:limit] + "...(truncated)"


def _items(doc: dict | None) -> dict:
    """Every rule and every change alert in a rules document, keyed by (kind, id)."""
    doc = doc or {}
    out = {("rule", r["id"]): r for r in doc.get("rules", []) if isinstance(r, dict) and "id" in r}
    out.update({("finding status", s["key"]): s for s in doc.get("suppressions", []) if isinstance(s, dict) and "key" in s})
    out.update({("resource tracker", rid): tracker for rid, tracker in doc.get("resource_trackers", {}).items()})
    out.update({("change alert", w["id"]): w for w in (doc.get("change_tracking") or {}).get("watch", [])
                if isinstance(w, dict) and "id" in w})
    return out


def _diff(old: dict | None, new: dict) -> list[dict]:
    """What a save changed, in enough detail to answer "who changed what from what to what"."""
    o, n, out = _items(old), _items(new), []
    for k in sorted(set(n) - set(o)):
        out.append({"kind": k[0], "id": k[1], "op": "added", "name": n[k].get("name"), "after": _short(n[k])})
    for k in sorted(set(o) - set(n)):
        out.append({"kind": k[0], "id": k[1], "op": "removed", "name": o[k].get("name"), "before": _short(o[k])})
    for k in sorted(set(o) & set(n)):
        if o[k] != n[k]:
            fields = sorted(f for f in set(o[k]) | set(n[k]) if o[k].get(f) != n[k].get(f))
            out.append({"kind": k[0], "id": k[1], "op": "changed", "name": n[k].get("name"), "fields": fields,
                        "before": {f: _short(o[k].get(f)) for f in fields}, "after": {f: _short(n[k].get(f)) for f in fields}})
    rest_o = {k: v for k, v in (old or {}).items() if k not in ("rules", "suppressions", "resource_trackers")}
    rest_n = {k: v for k, v in new.items() if k not in ("rules", "suppressions", "resource_trackers")}
    for d_ in (rest_o, rest_n):
        if isinstance(d_.get("change_tracking"), dict):
            d_["change_tracking"] = {k: v for k, v in d_["change_tracking"].items() if k != "watch"}
    for f in sorted(set(rest_o) | set(rest_n)):
        if rest_o.get(f) != rest_n.get(f):
            out.append({"kind": "setting", "id": f, "op": "changed", "before": _short(rest_o.get(f)), "after": _short(rest_n.get(f))})
    return out
