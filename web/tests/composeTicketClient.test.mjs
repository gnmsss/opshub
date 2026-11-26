import test from 'node:test';
import assert from 'node:assert/strict';
import {
  beginComposeByCapability, beginComposeTicket, dismissConfirmedComposeTicket, readComposeCapability, readSavedComposeTicket,
  storedComposeTicket, ticketBelongsToView,
} from '../src/composeTicketClient.mjs';

const scope = { actor: '11', server: 'aaaa1111aaaa1111', project: 'synthetic', action: 'down' };
const ticket = '1'.repeat(32);
const receipt = (phase='prepared', extra={}) => ({
  phase, first_use_until: 400, retained_until: ['completed','not_started'].includes(phase) ? 410 : 0, ...extra,
});
const response = (status,data) => ({ ok: status < 300, status, json: async () => data });
function env(fetcher) {
  const data = new Map();
  const calls = [];
  let held = false;
  const storage = {
    getItem: (k) => data.get(k) ?? null,
    setItem: (k,v) => data.set(k,v),
    removeItem: (k) => data.delete(k),
  };
  const locks = { async request(_name, options, use) {
    assert.deepEqual(options, {mode:'exclusive', ifAvailable:true});
    if (held) return use(null);
    held = true;
    try { return await use({mode:'exclusive'}); } finally { held=false; }
  } };
  const deps = { storage, locks, fetcher: (path, init) => {
    calls.push({path, ...init});
    assert.equal(init.credentials,'same-origin');
    assert.equal(init.cache,'no-store');
    if (!path.endsWith('/ticket-capability')) assert.equal(init.headers['X-OpsHub-Compose-Actor'],scope.actor);
    return fetcher(path,init);
  } };
  return { deps, data, calls };
}

test('all ticket writes follow explicit capability, identities and request bodies are strict', async () => {
  const seen = [];
  const fake = (status, data) => async (path, init) => {
    seen.push([path, init.method, init.cache]);
    return response(status, data);
  };
  for (const enabled of [true,false]) {
    assert.deepEqual(await readComposeCapability(undefined,fake(200,{enabled,actor_id:scope.actor})),{enabled,actor:scope.actor});
  }
  for (const data of [{enabled:'false',actor_id:scope.actor},{enabled:true,actor_id:scope.actor+'\n'},{}]) {
    await assert.rejects(readComposeCapability(undefined,fake(200,data)));
  }
  await assert.rejects(readComposeCapability(undefined,fake(404,{})));
  assert.ok(seen.every(([path,method,cache])=> path==='/api/docker/compose/ticket-capability' && method==='GET' && cache==='no-store'));
});

test('ticket is persisted before exactly one dispatch, then reload can do GET only', async () => {
  const fixture = env((path,init)=>{
    assert.ok(path.includes('/synthetic/down/tickets'));
    if (!path.endsWith('/attempt')) {
      assert.equal(init.method,'POST');
      assert.equal(init.body,'{}');
      return response(201,receipt('prepared',{ticket}));
    }
    assert.equal(init.headers['X-OpsHub-Compose-Ticket'],ticket);
    assert.ok(!path.includes(ticket));
    if (init.method==='POST') {
      assert.deepEqual(storedComposeTicket(scope.actor,fixture.deps.storage),{...scope,ticket});
      throw new Error('synthetic dropped response');
    }
    return response(200,receipt('unresolved'));
  });
  await assert.rejects(beginComposeTicket(scope,fixture.deps));
  const saved = storedComposeTicket(scope.actor,fixture.deps.storage);
  assert.deepEqual(saved,{...scope,ticket});
  assert.equal(storedComposeTicket('12',fixture.deps.storage),null);
  assert.equal(ticketBelongsToView(saved,scope.actor,'bbbb1111bbbb1111'),false);
  const rolled = await readSavedComposeTicket(saved,fixture.deps);
  assert.deepEqual(rolled,{phase:'unresolved'});
  await assert.rejects(beginComposeTicket(scope,fixture.deps));
  await assert.rejects(dismissConfirmedComposeTicket(saved,fixture.deps));
  assert.deepEqual(fixture.calls.map((x)=>x.method),['POST','POST','GET','GET']);
  assert.deepEqual([...fixture.data.values()].map(JSON.parse),[{...scope,ticket}]);
});

test('unavailable storage, no lock, and canceled flow never call execute', async () => {
  for (const defect of ['store-error','read-back','missing-lock','abort-after-save']) {
    const fixture = env((path) => {
      assert.ok(!path.endsWith('/attempt'));
      return response(201,receipt('prepared',{ticket}));
    });
    const c = new AbortController();
    fixture.deps.signal = c.signal;
    if (defect==='store-error') fixture.deps.storage.setItem=()=>{throw new Error('refused');};
    if (defect==='read-back') fixture.deps.storage.setItem=()=>{};
    if (defect==='missing-lock') fixture.deps.locks=undefined;
    if (defect==='abort-after-save') {
      await assert.rejects(beginComposeTicket(scope,fixture.deps,()=>c.abort()));
      assert.ok(storedComposeTicket(scope.actor,fixture.deps.storage));
    } else {
      await assert.rejects(beginComposeTicket(scope,fixture.deps));
    }
    assert.ok(fixture.calls.every((x)=>!x.path.endsWith('/attempt')));
  }
});

test('missing or expired is not closable; confirmed terminal requires fresh GET before local close', async () => {
  let phase = 'missing';
  const fixture = env((path,init)=>{
    if (!path.endsWith('/attempt')) return response(201,receipt('prepared',{ticket}));
    if (init.method==='POST') return response(409,receipt());
    return phase==='missing' ? response(404,{}) : response(200,receipt(phase));
  });
  assert.deepEqual(await beginComposeTicket(scope,fixture.deps),{phase:'prepared'});
  const saved = storedComposeTicket(scope.actor,fixture.deps.storage);
  assert.deepEqual(await readSavedComposeTicket(saved,fixture.deps),{phase:'missing'});
  await assert.rejects(dismissConfirmedComposeTicket(saved,fixture.deps));
  assert.ok(storedComposeTicket(scope.actor,fixture.deps.storage));
  phase='completed';
  await dismissConfirmedComposeTicket(saved,fixture.deps);
  assert.equal(storedComposeTicket(scope.actor,fixture.deps.storage),null);
  assert.deepEqual(fixture.calls.map((x)=>x.method),['POST','POST','GET','GET','GET']);
});

test('same-origin tab race can only prepare and dispatch once', async () => {
  let resume;
  const hold = new Promise((r)=>{resume=r;});
  const fixture = env(async (path) => {
    if (!path.endsWith('/attempt')) { await hold; return response(201,receipt('prepared',{ticket})); }
    return response(200,receipt('completed'));
  });
  const first = beginComposeTicket(scope,fixture.deps);
  await assert.rejects(beginComposeTicket({...scope, project:'another'},fixture.deps));
  resume();
  assert.deepEqual(await first,{phase:'completed'});
  assert.equal(fixture.calls.length,2);
});

test('only explicitly disabled capability without a saved ticket can use legacy', async () => {
  const { actor, ...target } = scope;
  let enabled = false;
  let legacy = 0;
  const fixture = env((path) => path.endsWith('/ticket-capability')
    ? response(200,{ enabled, actor_id:actor }) : response(404,{}));
  const openLegacy = (current)=>{ assert.equal(current,actor); legacy++; };
  await beginComposeByCapability({ enabled:false, actor },target,fixture.deps,openLegacy);
  assert.equal(legacy,1);
  enabled=true;
  await assert.rejects(beginComposeByCapability({ enabled:false, actor },target,fixture.deps,openLegacy));
  await assert.rejects(beginComposeByCapability({ enabled:true, actor },target,fixture.deps,openLegacy));
  enabled=false;
  fixture.deps.storage.setItem('opshub.compose.ticket.v1.'+actor,JSON.stringify({...scope,ticket}));
  await assert.rejects(beginComposeByCapability({ enabled:false, actor },target,fixture.deps,openLegacy));
  assert.equal(legacy,1);
  assert.equal(fixture.calls.filter((x)=>x.method==='POST').length,1);
});
