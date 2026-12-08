"""Compartment tree: loading, path resolution and scope resolution."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

import oci

from .collectors.base import iso, list_all


@dataclass
class Compartment:
    id: str
    name: str
    parent_id: str | None
    path: str  # "/" for the root, "/prod/web" otherwise
    depth: int = 0
    description: str | None = None
    lifecycle_state: str = "ACTIVE"
    time_created: str | None = None
    freeform_tags: dict = field(default_factory=dict)
    defined_tags: dict = field(default_factory=dict)


class CompartmentTree:
    def __init__(self, items: list[Compartment], root_id: str):
        self.root_id = root_id
        self.by_id = {c.id: c for c in items}
        self.children: dict[str, list[str]] = {}
        for c in items:
            if c.parent_id:
                self.children.setdefault(c.parent_id, []).append(c.id)
        self._by_path = {c.path.lower(): c.id for c in items}

    # ---- loading -------------------------------------------------------
    @classmethod
    def load(cls, ctx) -> "CompartmentTree":
        ident = ctx.client(oci.identity.IdentityClient, ctx.home_region)
        raw = list_all(
            ident.list_compartments, ctx.tenancy_id,
            compartment_id_in_subtree=True, access_level="ANY", lifecycle_state="ACTIVE",
        )
        root = Compartment(ctx.tenancy_id, "(root)", None, "/", 0, "Tenancy root compartment")
        by_id = {c.id: c for c in raw}
        paths: dict[str, tuple[str, int]] = {ctx.tenancy_id: ("/", 0)}

        def resolve(cid: str) -> tuple[str, int]:
            if cid in paths:
                return paths[cid]
            c = by_id[cid]
            if c.compartment_id not in by_id and c.compartment_id != ctx.tenancy_id:
                paths[cid] = ("/" + c.name, 1)  # orphaned parent; best effort
                return paths[cid]
            ppath, pdepth = resolve(c.compartment_id)
            paths[cid] = (("" if ppath == "/" else ppath) + "/" + c.name, pdepth + 1)
            return paths[cid]

        items = [root]
        for c in raw:
            p, d = resolve(c.id)
            items.append(Compartment(
                c.id, c.name, c.compartment_id, p, d, c.description, c.lifecycle_state,
                iso(c.time_created), dict(c.freeform_tags or {}),
                {k: dict(v) for k, v in (c.defined_tags or {}).items()},
            ))
        return cls(items, ctx.tenancy_id)

    def to_list(self) -> list[dict]:
        return [asdict(c) for c in self.by_id.values()]

    @classmethod
    def from_list(cls, items: list[dict], root_id: str) -> "CompartmentTree":
        return cls([Compartment(**i) for i in items], root_id)

    # ---- lookup --------------------------------------------------------
    def get(self, cid: str) -> Compartment:
        return self.by_id[cid]

    def resolve(self, token: str) -> str | None:
        t = (token or "").strip()
        if t.startswith("ocid1."):
            return t if t in self.by_id else None
        if t.lower() in ("", "/", "root", "(root)", "<root>", "tenancy"):
            return self.root_id
        return self._by_path.get("/" + t.strip("/").lower())

    def subtree(self, cid: str) -> set[str]:
        out, stack = set(), [cid]
        while stack:
            cur = stack.pop()
            if cur in out:
                continue
            out.add(cur)
            stack.extend(self.children.get(cur, []))
        return out

    def resolve_scope(self, include: list[str], exclude: list[str],
                      include_subtree: bool = True, exclude_subtree: bool = True
                      ) -> tuple[set[str], list[str]]:
        """Return (compartment ids in scope, unresolved tokens).

        An empty include list means the whole tenancy. A non-empty include list that
        resolves to nothing yields an empty scope (never silently widens).
        """
        unresolved: list[str] = []
        if include:
            selected: set[str] = set()
            for tok in include:
                cid = self.resolve(tok)
                if cid is None:
                    unresolved.append(tok)
                    continue
                selected |= self.subtree(cid) if include_subtree else {cid}
        else:
            selected = set(self.by_id)
        for tok in exclude:
            cid = self.resolve(tok)
            if cid is None:
                unresolved.append(tok)
                continue
            selected -= self.subtree(cid) if exclude_subtree else {cid}
        return selected, unresolved


class CompartmentNames:
    """OCID -> compartment path, kept as one small object in the findings bucket so that looking a name up costs
    a bucket read, not an IAM call. The orchestrator refreshes it from the tree it already loads for every scan
    (no extra calls); when something needs an OCID the cache does not know (a compartment created since), a single
    list call resolves it and refreshes the whole cache. IDs that still cannot be found (deleted compartments) are
    remembered for RETRY_SECONDS so they are not looked up again and again."""

    KEY = "cache/compartments.json"
    RETRY_SECONDS = 6 * 3600

    def __init__(self, store, loader=None, clock=None):
        import time
        self.store, self.loader, self._now = store, loader, clock or time.time
        self._data: dict | None = None

    def _read(self) -> dict:
        if self._data is None:
            raw = self.store.get_json(self.KEY) if self.store is not None else None
            self._data = raw if isinstance(raw, dict) else {}
            self._data.setdefault("paths", {})
            self._data.setdefault("missing", {})
        return self._data

    def lookup(self, ids) -> dict[str, str]:
        """Cache only: never calls the API."""
        paths = self._read()["paths"]
        return {i: paths[i] for i in set(ids) if i in paths}

    def resolve(self, ids) -> dict[str, str]:
        ids = {i for i in ids if i}
        data = self._read()
        now = self._now()
        unknown = [i for i in ids if i not in data["paths"]
                   and (i not in data["missing"] or now - data["missing"][i] > self.RETRY_SECONDS)]
        if unknown and self.loader is not None:
            tree = self.loader()                       # one tenancy-wide list call
            data["paths"] = {c.id: c.path for c in tree.by_id.values()}
            data["missing"] = {i: now for i in unknown if i not in data["paths"]}
            data["updated"] = now
            self.store.put_json(self.KEY, data)
        return {i: data["paths"][i] for i in ids if i in data["paths"]}

    @classmethod
    def save_tree(cls, store, tree) -> None:
        """Called after a scan loaded the tree anyway: refresh the cache for free."""
        import time
        store.put_json(cls.KEY, {"paths": {c.id: c.path for c in tree.by_id.values()}, "missing": {}, "updated": time.time()})
