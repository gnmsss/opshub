import assert from 'node:assert/strict';
import test from 'node:test';
import { composeViewKey, createComposeViewScope, isComposeViewTarget } from '../src/composeViewScope.mjs';
import { beginComposeByCapability, dismissConfirmedComposeTicket, storedComposeTicket } from '../src/composeTicketClient.mjs';

const A = '0000111100001111';
const B = '0000222200002222';
const row = (server_id, project='shared') => ({ server_id, project, id:'fixture-'+project.length, name:'fixture container' });
const server = (id) => ({id,name:'fixture-'+id,online:true,docker:true});
const snapshot = (servers,containers) => ({servers,containers});
const deferred = () => {
  let resolve, reject;
  const promise = new Promise((ok, err) => { resolve = ok; reject = err; });
  return { promise, resolve, reject };
};
const response = (status, data) => ({ ok:status < 300, status, json:async () => data });

test('A -> B -> A never reuses an overview or action lease, even when name is identical', async () => {
  const scopeA = createComposeViewScope(A);
  const scopeB = createComposeViewScope(B);
  const a1 = scopeA.open(), old = scopeA.begin();
  const pending = deferred();
  const late = pending.promise.then(rows => scopeA.accept(old, snapshot([server(A)], rows)));
  assert.ok(scopeA.owns(old));
  assert.equal(scopeA.permits(old, A, 'shared'), false);
  scopeA.close(a1);
  assert.equal(old.signal.aborted, true);
  scopeB.open();
  const onB = scopeB.begin();
  assert.equal(scopeB.accept(onB, snapshot([server(B)],[row(B)])).state, 'complete');
  assert.equal(scopeB.permits(onB, A, 'shared'), false);
  assert.equal(scopeB.permits(onB, B, 'shared'), true);
  const a2 = scopeA.open(), newest = scopeA.begin();
  scopeA.close(a1); // stale cleanup does not close the latest incarnation
  assert.notEqual(a1, a2);
  assert.equal(newest.signal.aborted, false);
  pending.resolve([row(A)]);
  assert.equal(await late, null);
  assert.equal(scopeA.permits(old, A, 'shared'), false);
  assert.equal(scopeA.accept(newest,snapshot([server(A)],[row(A)])).state, 'complete');
  assert.equal(scopeA.permits(newest, A, 'shared'), true);
});

test('refresh revokes visible selection/confirmation and suppresses old rejection', async () => {
  const scope = createComposeViewScope(A);
  scope.open();
  const first = scope.begin();
  scope.accept(first,snapshot([server(A)],[row(A)]));
  assert.equal(scope.permits(first, A, 'shared'), true);
  const failure = deferred();
  const late = failure.promise.catch(() => scope.owns(first));
  const second = scope.begin();
  assert.equal(first.signal.aborted, true);
  assert.equal(scope.permits(first, A, 'shared'), false);
  assert.equal(scope.permits(second, A, 'shared'), false);
  failure.reject(new Error('obsolete request failed'));
  assert.equal(await late, false);
  assert.throws(() => scope.accept(second,snapshot([server(A)],[row(A),row(B)])));
  assert.equal(scope.permits(second, A, 'shared'), false);
  assert.equal(scope.accept(second,snapshot([server(A)],[row(A,'new')])).state, 'complete');
  assert.equal(scope.permits(second, A, 'shared'), false);
  assert.equal(scope.permits(second, A, 'new'), true);
});

test('fleet scopes exact (server, project) rather than project name, and no malformed rows are actionable', () => {
  assert.equal(isComposeViewTarget(), true);
  assert.equal(isComposeViewTarget(A), true);
  for (const invalid of ['', 'fleet', '/api', A+'\n']) assert.equal(isComposeViewTarget(invalid), false);
  assert.notEqual(composeViewKey(), composeViewKey('fleet'));
  assert.notEqual(composeViewKey(A), composeViewKey(B));
  const scope = createComposeViewScope();
  assert.equal(scope.begin(), null);
  scope.open();
  const lease = scope.begin();
  assert.equal(scope.accept(lease,snapshot([server(A),server(B)],[row(A),row(B,'other'),row(B,'bad\nvalue')])).state,'complete');
  assert.equal(scope.permits(lease, A, 'shared'), true);
  assert.equal(scope.permits(lease, B, 'other'), true);
  assert.equal(scope.permits(lease, B, 'shared'), false);
  assert.equal(scope.permits(lease, B, 'bad\nvalue'), false);
  const next = scope.begin();
  assert.throws(() => scope.accept(next,snapshot([server(A)],[row(A),row('bad-server')])));
  assert.equal(scope.permits(next, A, 'shared'), false);
});

test('active capability and reconciliation abort on scope departure, ignoring late successful responses', async () => {
  const scope = createComposeViewScope(A);
  const incarnation = scope.open(), lease = scope.begin();
  scope.accept(lease,snapshot([server(A)],[row(A)]));
  const storage = (() => {
    const data = new Map();
    return { getItem: k => data.get(k) ?? null, setItem: (k,v) => data.set(k,v), removeItem: k => data.delete(k) };
  })();
  const pendingCap = deferred();
  const deps = { signal:lease.signal, storage, fetcher: () => pendingCap.promise };
  let fallback = 0;
  const started = beginComposeByCapability({enabled:false, actor:'11'},
    {server:A, project:'shared', action:'down'}, deps, () => fallback++);
  scope.close(incarnation);
  pendingCap.resolve(response(200, {enabled:false, actor_id:'11'}));
  await assert.rejects(started);
  assert.equal(fallback, 0);

  const recorded = { actor:'11', server:A, project:'shared', action:'down', ticket:'1'.repeat(32) };
  storage.setItem('opshub.compose.ticket.v1.11', JSON.stringify(recorded));
  const reopened = scope.open(), next = scope.begin();
  const done = deferred();
  let reads = 0;
  const closing = dismissConfirmedComposeTicket(recorded, {
    signal:next.signal, storage,
    locks:{request: async (_key, _opts, execute) => execute({mode:'exclusive'})},
    fetcher: async (path, init) => {
      assert.equal(path.includes(A), true);
      assert.equal(init.method, 'GET');
      reads++;
      return done.promise;
    },
  });
  scope.close(reopened);
  done.resolve(response(200, {phase:'completed',first_use_until:100,retained_until:200}));
  await assert.rejects(closing);
  assert.equal(reads, 1);
  assert.deepEqual(storedComposeTicket('11', storage), recorded);
});

test('successful empty, no servers, no engine access, and mixed success are distinct', () => {
  const scope = createComposeViewScope();
  scope.open();
  assert.deepEqual(scope.accept(scope.begin(), snapshot([server(A)], [row(A, '')])), {
    state:'complete', readable:1, total:1, unsupported:0, containers:[],
  });
  assert.equal(scope.accept(scope.begin(), snapshot([], [])).state, 'no_servers');
  const offline = {...server(B), online:false, docker:false, error:'private-engine-diagnostic'};
  const stale = {...row(B), id:'old-unavailable-container'};
  let lease = scope.begin();
  assert.equal(scope.accept(lease, snapshot([offline], [stale])).state, 'unavailable');
  assert.equal(scope.permits(lease, B, 'shared'), false);
  lease = scope.begin();
  const raw = {...row(A), state:'strange-private-state', status:'Up (healthy)', server_name:'misleading-alias'};
  const mixed = scope.accept(lease, snapshot([server(A), offline], [raw, stale]));
  assert.equal(mixed.state, 'partial');
  assert.deepEqual([mixed.readable,mixed.total,mixed.containers.length], [1,2,1]);
  assert.equal(mixed.containers[0].server_name, server(A).name);
  assert.equal(mixed.containers[0].state, '状态未知');
  assert.equal(mixed.containers[0].running, false);
  assert.doesNotMatch(JSON.stringify(mixed), /private|healthy|alias|old-unavailable-container/);
  assert.equal(scope.permits(lease, A, 'shared'), true);
  assert.equal(scope.permits(lease, B, 'shared'), false);
});

test('malformed, contradictory, missing, foreign or duplicate data never grants an operation', () => {
  const scope = createComposeViewScope(A);
  scope.open();
  for (const invalid of [
    {containers:[row(A)]}, snapshot([], []), snapshot([server(A),server(A)],[row(A)]),
    snapshot([server(B)],[row(B)]), snapshot([server(A)],[row(B)]),
    snapshot([{...server(A),online:false}],[]), snapshot([{...server(A),docker:'yes'}],[]),
    snapshot([server(A)],[row(A),row(A)]),
    snapshot([server(A)],[row(A),{...row(A),project:''}]),
    snapshot([server(A)],[{...row(A),project:'not a project'},row(A)]),
  ]) {
    const lease=scope.begin();
    assert.ok(scope.accept(lease, snapshot([server(A)], [row(A)])));
    assert.throws(() => scope.accept(lease, invalid));
    assert.equal(scope.permits(lease, A, 'shared'), false);
  }
  const stale=scope.begin(), active=scope.begin();
  assert.equal(scope.accept(active,snapshot([{...server(A),docker:false}],[row(A)])).state,'unavailable');
  assert.equal(scope.accept(stale,snapshot([server(A)],[row(A)])),null);
  assert.equal(scope.permits(active,A,'shared'),false);
});

test('running is an observed state, and unsupported project labels are not confirmed empty', () => {
  const scope=createComposeViewScope(A);
  scope.open();
  const running = {...row(A), state:'running', status:'Up (healthy)'};
  const unsupported={...row(A), id:'another-fixture', project:'bad\nproject'};
  const observed=scope.accept(scope.begin(),snapshot([server(A)],[running,unsupported]));
  assert.equal(observed.unsupported,1);
  assert.deepEqual(observed.containers.map(c=>[c.running,c.state]),[[true,'运行中']]);
  assert.doesNotMatch(JSON.stringify(observed), /healthy|bad/);
});

test('persisted zero-container compose_projects remain visible and permitted on available servers', () => {
  const managed = (server_id, name = 'stopped-stack', extra = {}) => ({
    server_id,
    server_name: 'ignored-alias',
    name,
    work_dir: `/opt/stacks/${name}`,
    compose_file: 'docker-compose.yml',
    managed: true,
    status: 'stopped',
    total: 0,
    running: 0,
    revision: 2,
    ...extra,
  });

  const scope = createComposeViewScope();
  scope.open();
  const lease = scope.begin();
  const offline = { ...server(B), online: false, docker: false, error: 'offline' };
  const snap = scope.accept(lease, {
    servers: [server(A), offline],
    containers: [],
    compose_projects: [managed(A, 'stopped-stack'), managed(B, 'offline-stack')],
  });
  assert.equal(snap.state, 'partial');
  assert.equal(snap.containers.length, 0);
  assert.equal(snap.composeProjects.length, 1);
  assert.equal(snap.composeProjects[0].name, 'stopped-stack');
  assert.equal(snap.composeProjects[0].server_name, server(A).name);
  assert.equal(snap.composeProjects[0].workingDir, '/opt/stacks/stopped-stack');
  assert.equal(scope.permits(lease, A, 'stopped-stack'), true);
  assert.equal(scope.permits(lease, B, 'offline-stack'), false);

  // Malformed, foreign, or duplicate compose_projects must reject the overview and revoke permits.
  for (const bad of [
    'not-an-array',
    [managed('deadbeefdeadbeef', 'foreign')],
    [managed(A, 'bad name!')],
    [managed(A, 'dup'), managed(A, 'dup')],
    [managed(A, 'bad-status', { status: 'unknown' })],
    [managed(A, 'bad-count', { total: 1, running: 2 })],
  ]) {
    const next = scope.begin();
    assert.throws(() => scope.accept(next, { servers: [server(A)], containers: [], compose_projects: bad }));
    assert.equal(scope.permits(next, A, 'stopped-stack'), false);
  }
});
