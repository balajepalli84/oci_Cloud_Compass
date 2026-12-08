"""An in-memory legacy findings store with the current-finding index (as nosql_store keeps it), for v3 tests."""
import json

from guard.current_findings import merge_states, summarize
from guard.store import MemoryStore


class LegacyCurrentStore(MemoryStore):
    current_findings_ready = True

    def __init__(self, name):
        super().__init__(name)
        self.states = {}

    def merge_finding(self, history):
        self.states[history["key"]] = merge_states(self.states.get(history["key"]), json.loads(json.dumps(history)))

    def current_finding(self, key):
        state = self.states.get(key)
        return summarize(json.loads(json.dumps(state)), None) if state else None

    def current_finding_history(self, key):
        state = self.states.get(key)
        return json.loads(json.dumps(state)) if state else None

    def iter_current_findings(self, lower, upper):
        for key in sorted(self.states):
            row = self.current_finding(key)
            if lower <= row["lastSeen"][:10] <= upper:
                yield row
