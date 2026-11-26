import test from 'node:test';
import assert from 'node:assert/strict';
import { readComposeHealth } from '../src/composeHealth.mjs';

const A='0123456789abcdef';
const counts={observed:4,healthy:1,unhealthy:1,starting:1,not_running:0,probe_disabled:1,unknown:2,excluded:1};
const response=(status, data) => ({status,json:async()=>data});

test('one manual action performs one fixed same-origin GET and only keeps verified counts', async()=>{
  let calls=0;
  const signal=new AbortController().signal;
  const got=await readComposeHealth(A,'my-project',signal,()=>true,async(path,init)=>{
    calls++;
    assert.equal(path,'/api/servers/'+A+'/docker/compose-health/my-project');
    assert.deepEqual(init,{method:'GET',signal,credentials:'same-origin',redirect:'error',cache:'no-store',headers:{Accept:'application/json'}});
    return response(200,{...counts,diagnostics:'never-render-this'});
  });
  assert.deepEqual(got,{kind:'sample',data:counts});
  assert.equal(calls,1);
});

test('404 reads no diagnostic body and does not fall back or retry',async()=>{
  let calls=0;
  const gone=await readComposeHealth(A,'my-project',new AbortController().signal,()=>true,async()=>{
    calls++;
    return {status:404,json:()=>assert.fail('raw body unexpectedly read')};
  });
  assert.deepEqual(gone,{kind:'unavailable'});
  assert.equal(calls,1);
});

test('stale lease or abort suppresses even a late successful same-project response',async()=>{
  const never=()=>assert.fail('unauthorized fetch');
  assert.deepEqual(await readComposeHealth(A,'bad\nproject',new AbortController().signal,()=>true,never),{kind:'error'});
  assert.equal(await readComposeHealth(A,'same-name',new AbortController().signal,()=>false,never),null);
  const controller=new AbortController();
  let approve=true;
  let resolve;
  const old=readComposeHealth(A,'same-name',controller.signal,()=>approve,async()=>({status:200,json:()=>new Promise(r=>resolve=r)}));
  await Promise.resolve();
  approve=false;
  controller.abort();
  approve=true;
  resolve(counts);
  assert.equal(await old,null);
});

test('old response contract stays honest, and inconsistent counts are unverified',async()=>{
  const get=(v)=>readComposeHealth(A,'project',new AbortController().signal,()=>true,async()=>response(200,v));
  const {probe_disabled, ...old}=counts;
  assert.deepEqual(await get({...old,observed:3}),{kind:'sample',data:{...old,observed:3}});
  for(const v of [{...counts,healthy:10},{...counts,unknown:13},{...counts,probe_disabled:'1'},{...counts,excluded:-1}]) {
    assert.deepEqual(await get(v),{kind:'error'});
  }
});
