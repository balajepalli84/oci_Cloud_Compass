"""Inventory observed by successful scans, independent of the OCI Search index."""
import json
from concurrent.futures import ThreadPoolExecutor


PREFIX = "state/observed/"


def observed_compartments(store):
    """Read recorded occupancy once per plan, keyed by region and collector type."""
    def read(key):
        region, resource_type = key.removeprefix(PREFIX).removesuffix(".json").split("/", 1)
        state = store.get_json(key)
        if state is None:
            raise RuntimeError(f"Could not read observed compartments for {resource_type} in {region}")
        return (region, resource_type), {cid for cid, (_, present) in state.items() if present}

    with ThreadPoolExecutor(max_workers=8) as pool:
        return dict(pool.map(read, store.list(PREFIX)))


def remember_scan(store, region, resource_type, observed_at, checked, occupied):
    """Merge observations from parallel shards without overwriting a newer scan."""
    key = f"{PREFIX}{region}/{resource_type}.json"
    for _ in range(10):
        raw, etag = store.get_with_etag(key)
        state = json.loads(raw) if raw else {}
        updates = {cid: [observed_at, cid in occupied] for cid in checked | occupied
                   if (cid in occupied or cid in state) and observed_at >= state.get(cid, [""])[0]}
        if all(state.get(cid) == value for cid, value in updates.items()):
            return
        body = json.dumps({**state, **updates}, separators=(",", ":"))
        if (store.put_if_match(key, body, etag) if etag is not None else store.put_new(key, body)):
            return
    raise RuntimeError(f"Could not save observed compartments for {resource_type} in {region}")
