import test from 'node:test';
import assert from 'node:assert/strict';
import { composeAuditReceiptLink, currentComposeReceiptState, readComposeReceipts, readExactComposeReceipt, validateComposeReceipts } from '../src/composeReceipts.mjs';

const A = '1111111111111111';
const B = '2222222222222222';
const response = (server, names, truncated = false) => ({
  server_id: server, unresolved_projects: names, truncated,
});

test('receipt proves local controller state, independent of container labels', async () => {
  const seen = [];
  const fake = async (path, init) => {
    seen.push(path);
    assert.equal(init.method, 'GET');
    assert.equal(init.credentials, 'same-origin');
    assert.equal(init.cache, 'no-store');
    assert.ok(init.signal instanceof AbortSignal);
    return { ok: true, status: 200, json: async () => response(A, ['gone-after-down']) };
  };
  for (let reload = 0; reload < 2; reload++) {
    assert.deepEqual(await readComposeReceipts(A, undefined, fake), {
      state: 'ready', projects: ['gone-after-down'], truncated: false,
    });
  }
  assert.deepEqual(seen, Array(2).fill(`/api/servers/${A}/docker/compose/receipts`));
});

test('bounded DTO rejects cross-target, duplicated, oversize and unsafe fields', async () => {
  const entries = Array.from({ length: 101 }, (_, idx) => `project-${String(idx).padStart(3, '0')}`);
  for (const value of [
    response(B, ['should-not-show']), response(A, ['z', 'a']), response(A, ['a', 'a']),
    response(A, ['a/b']), response(A, ['a\n']), response(A, entries), response(A, [], true),
    { ...response(A, ['ok']), unexpected: 'must reject extra DTO fields' },
  ]) {
    assert.throws(() => validateComposeReceipts(value, A));
  }
  assert.equal(validateComposeReceipts(response(A, entries.slice(0, 100), true), A).truncated, true);
  assert.deepEqual(validateComposeReceipts(response(A, []), A), { projects: [], truncated: false });
  await assert.rejects(readComposeReceipts('../outside', undefined, () => assert.fail('out of scope')));
});

test('only same target and revision can render when switching or refreshing', async () => {
  const prior = { server: A, generation: 1, state: 'ready', projects: ['only-a'], truncated: false };
  assert.equal(currentComposeReceiptState(A, 1, prior), prior);
  assert.deepEqual(currentComposeReceiptState(A, 2, prior), { state: 'loading' });
  assert.deepEqual(currentComposeReceiptState(B, 1, prior), { state: 'loading' });
  assert.deepEqual(currentComposeReceiptState(B, 0, null), { state: 'loading' });

  let enter;
  let finish;
  const entered = new Promise((resolve) => { enter = resolve; });
  const body = new Promise((resolve) => { finish = resolve; });
  const controller = new AbortController();
  const old = readComposeReceipts(A, controller.signal, async () => ({
    ok: true, status: 200, json: () => { enter(); return body; },
  }));
  await entered;
  controller.abort();
  finish(response(A, ['late-project']));
  await assert.rejects(old);
});

test('authorization and missing target never look like a successful empty state', async () => {
  for (const [status, state] of [[401, 'denied'], [403, 'denied'], [404, 'missing']]) {
    assert.deepEqual(await readComposeReceipts(A, undefined, async () => ({
      ok: false, status, json: () => assert.fail('must not parse rejected data'),
    })), { state });
  }
  await assert.rejects(readComposeReceipts(A, undefined, async () => ({ ok: false, status: 503 })));
  await assert.rejects(readComposeReceipts(A, undefined, () => new Promise(() => {}), 5));
});

test('audit exposes a lookup link only for canonical selected Compose rows', () => {
  const entry = { action: 'POST /api/servers/{id}/docker/compose/{project}/{action}', target: `${A} / demo-project / down`, id: 41 };
  assert.equal(composeAuditReceiptLink(entry), `/servers/${A}?tab=compose-receipts&compose_attempt=41`);
  for (const row of [{ ...entry, id: 0 }, { ...entry, action: 'POST /other' },
    { ...entry, target: `${A} / ../invalid / down` }, { ...entry, target: entry.target+' / overflow' },
    { ...entry, target: `${A} / project / delete` }]) assert.equal(composeAuditReceiptLink(row), null);
});

test('exact settled lookup never interprets a missing or out-of-scope receipt as success', async () => {
  const expected = { server_id: A, audit_id: '41', project: 'gone-site', action: 'down', status: 'completed' };
  const read = (reply, status = 200) => readExactComposeReceipt(A, '41', undefined, async (path, init) => {
    assert.equal(path, `/api/servers/${A}/docker/compose/receipts/41`);
    assert.equal(init.method, 'GET');
    assert.equal(init.cache, 'no-store');
    return { ok: status === 200, status, json: async () => reply };
  });
  assert.deepEqual(await read(expected), { state: 'completed', project: 'gone-site', action: 'down' });
  assert.deepEqual(await read({ ...expected, status: 'unresolved' }), { state: 'unresolved', project: 'gone-site', action: 'down' });
  assert.deepEqual(await read(expected, 404), { state: 'missing' });
  assert.deepEqual(await read(expected, 401), { state: 'denied' });
  assert.deepEqual(await readExactComposeReceipt(A, '41\n', undefined, () => assert.fail('malformed ID must not fetch')), { state: 'missing' });
  for (const reply of [{ ...expected, audit_id: '42' }, { ...expected, server_id: B },
    { ...expected, status: 'http_200' }, { ...expected, project: '../private' }]) await assert.rejects(read(reply));
});
