import assert from 'node:assert/strict';
import test from 'node:test';
import { findPage, readCapture } from './auditui/history.js';
import {
  blankView,
  liveSelection,
  matchesRow,
  refreshSelection,
  restoreSelection,
} from './auditui/selection.js';

test('exact handle search uses recorded identities, including PCR zero', () => {
  const event = { Refs: [], Effects: ['0x00000007'], HandleRefs: [0x80000000] };
  assert.ok(matchesRow(event, { q: 'handle:0x80000000' }, false));
  assert.ok(!matchesRow(event, { q: 'handle:0x7' }, false));
  assert.ok(!matchesRow(event, { q: 'handle:0x0' }, false));
  const pcr = { PCR: { Bank: 11, Algorithm: 'SHA-256', Index: 0 } };
  assert.ok(matchesRow(pcr, { q: 'handle:0x0' }, true));
  assert.ok(!matchesRow({ Address: '0x00000000' }, { q: 'handle:0x0' }, true));
});

test('restore checks stream identity and refresh preserves the selection', () => {
  const next = {
    Stream: 'open',
    Events: [{ Cursor: '5', Failed: true }, { Cursor: '6' }, { Cursor: '7', Host: true }],
    Closed: true,
  };
  assert.equal(restoreSelection(next, new URLSearchParams('stream=old&id=6')), null);
  const initial = restoreSelection(next, new URLSearchParams());
  assert.equal(initial.trace.id, '5');
  assert.equal(liveSelection(next).trace.id, '6');
  const paused = restoreSelection(next, new URLSearchParams('stream=open&id=1'));
  assert.equal(refreshSelection(paused, next).trace.id, '1');
  const filtered = blankView();
  filtered.trace.refused = true;
  assert.equal(refreshSelection(filtered, next).trace.id, '5');
  assert.equal(filtered.trace.id, '');
});

test('failed reads never supply an empty replacement capture', async (t) => {
  const fetch = t.mock.method(globalThis, 'fetch', async () => {
    throw new Error('offline');
  });
  const signal = new AbortController().signal;
  assert.ok((await readCapture(signal)).error);
  for (const status of [500, 503]) {
    fetch.mock.mockImplementation(async () => Response.json({ Notice: 'Unavailable' }, { status }));
    assert.deepEqual(await readCapture(signal), { error: 'Unavailable' });
  }
  fetch.mock.mockImplementation(async () => Response.json({ Notice: 'Inspection disabled' }));
  assert.deepEqual(await readCapture(signal), { capture: { Notice: 'Inspection disabled' } });
});

test('a moving ring permits one shorter read only if it still contains the target', async (t) => {
  const latest = {
    Stream: 'open',
    Cursor: '1000',
    Oldest: '1',
    PageSize: 200,
    Events: [{ Cursor: '801' }],
  };
  const requests = [];
  let retryStatus = 200;
  t.mock.method(globalThis, 'fetch', async (path) => {
    const params = new URL(path, 'http://localhost').searchParams;
    requests.push(Object.fromEntries(params));
    if (params.get('first') === '1' || retryStatus === 410)
      return Response.json({ Oldest: String(requests.length + 1), Notice: 'Expired' }, { status: 410 });
    if (retryStatus === 409) return Response.json({ Notice: 'Reopened' }, { status: 409 });
    const Events = Array.from({ length: 199 }, (_, i) => ({ Cursor: String(i + 2) }));
    return Response.json({ Events });
  });
  const opts = { signal: new AbortController().signal, reading() {}, matches: () => false };
  const result = await findPage(latest, '150', 0, opts);
  assert.deepEqual(requests, [
    { stream: 'open', first: '1', last: '200' },
    { stream: 'open', first: '2', last: '200' },
  ]);
  assert.equal(result.capture.Events[148].Cursor, '150');
  assert.equal(result.capture.Oldest, '2');
  assert.equal(result.capture.Cursor, '1000');
  assert.equal(latest.Oldest, '1');

  requests.length = 0;
  assert.equal((await findPage(latest, '1', 0, opts)).error, 'Expired');
  assert.equal(requests.length, 1);
  requests.length = 0;
  retryStatus = 409;
  assert.ok((await findPage(latest, '150', 0, opts)).stale);
  requests.length = 0;
  retryStatus = 410;
  assert.equal((await findPage(latest, '150', 0, opts)).error, 'Expired');
  assert.equal(requests.length, 2);
});
