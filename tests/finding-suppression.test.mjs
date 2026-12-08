import assert from 'node:assert/strict';
import test from 'node:test';
import { loadFindingByKey } from '../ui/src/data.js';

test('refresh uses the scan status after a suppression is removed', async (t) => {
  const key = 'rule|resource';
  const finding = { key, metadata: { rule_id: 'rule' }, status: 'OPEN' };
  const entry = { history: [{ action: 'suppressed' }] };
  const previousFetch = globalThis.fetch;
  globalThis.fetch = async () => ({ ok: true, json: async () => ({
    current: [finding], rules: {}, manual: { [key]: entry },
  }) });
  globalThis.window = { location: { href: 'https://example.test/admin/' } };
  t.after(() => { delete globalThis.window; globalThis.fetch = previousFetch; });
  for (const state of [undefined, 'SUPPRESSED', 'CLEARED', 'SUPPRESSED', 'CLEARED']) {
    entry.state = state;
    const row = await loadFindingByKey(key);
    assert.equal(row.status, state === 'CLEARED' ? 'OPEN' : 'SUPPRESSED');
    assert.equal(Boolean(row.suppression), state !== 'CLEARED');
    assert.deepEqual(row.manual_history, entry.history);
  }
  finding.status = 'RESOLVED';
  assert.equal((await loadFindingByKey(key)).status, 'RESOLVED');
});
