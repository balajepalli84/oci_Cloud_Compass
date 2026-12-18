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

test('category survives a stale cursor and stale rows are discarded', async (t) => {
  const { apiAvailable, streamApi } = await import('../ui/src/data.js');
  const pages = [];
  const previousFetch = globalThis.fetch;
  globalThis.window = { location: { protocol: 'https:', href: 'https://example.test/' } };
  t.after(() => { delete globalThis.window; globalThis.fetch = previousFetch; });
  globalThis.fetch = async (input) => {
    const url = new URL(input);
    if (url.pathname.endsWith('health')) return Response.json({ ok:true, current_findings:true, finding_search:true });
    assert.equal(url.searchParams.get('category'), 'nist si-7');
    pages.push(url.searchParams.get('page'));
    if (pages.length === 2) return Response.json({ error:'Invalid cursor.' }, { status:400 });
    return Response.json({current:[{key:String(pages.length), status:'OPEN', metadata:{rule_id:'NIST-SI-7.1'}}],
      rules:{}, manual:{}, anchor:'2026-12-09', next:pages.length === 1 ? {page:'stale'} : null});
  };
  await apiAvailable();
  let result, state;
  await streamApi(0, (name, data, info) => { result=data; state=info.state; }, {
    only:['findings'], findingSearch:{category:'nist si-7', view:'OPEN'}
  });
  assert.deepEqual(pages, [null, 'stale', null]);
  assert.equal(state, 'ready');
  assert.deepEqual(result.rows.map(row => row.key), ['3']);
});

test('transient failures retry the same cursor and preserve earlier rows', async t => {
  const { apiAvailable, streamApi } = await import('../ui/src/data.js');
  const original = globalThis.fetch;
  globalThis.window = {location:{protocol:'https:',href:'https://example.test/'}};
  t.after(()=>{delete globalThis.window;globalThis.fetch=original;});
  const reads = [];
  globalThis.fetch = async input => {
    const url = new URL(input);
    if (url.pathname.endsWith('health')) return Response.json({ok:true,current_findings:true,finding_search:true});
    reads.push(url.search);
    if (reads.length === 2 || reads.length === 3) return new Response(null,{status:504});
    const first = reads.length === 1;
    return Response.json({current:Array.from({length:50},(_,i)=>({
      key:String((first ? 0 : 50)+i),status:'OPEN',metadata:{rule_id:'NET-1'}
    })),rules:{},manual:{},anchor:'2026-12-18',next:first ? {page:'p2'} : null});
  };
  await apiAvailable();
  let data, progress;
  await streamApi(0, (_,result,info)=>{data=result;progress=info;}, {only:['findings'],findingSearch:{view:'OPEN'}});
  await progress.loadMore();
  assert.equal(progress.state,'error');
  assert.equal(data.rows.length,50);
  assert.equal(progress.more,true);
  await progress.loadMore();
  assert.equal(progress.state,'ready');
  assert.equal(new Set(data.rows.map(r=>r.key)).size,100);
  assert.equal(reads.length,4);
  assert.equal(new Set(reads.slice(1)).size,1);
});
