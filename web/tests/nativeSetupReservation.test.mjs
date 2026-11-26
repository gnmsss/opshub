import test from 'node:test'
import assert from 'node:assert/strict'
import { validateNativeAttempt,validateNativeStatus,validateNativePrepared,nativeSetupApi } from '../src/nativeSetupReservation.mjs'
import { createNativeSetupRun } from '../src/nativeSetup.mjs'
const server='a'.repeat(16), id='b'.repeat(32), hash='c'.repeat(64)
const attempt=(patch={})=>({id,server_id:server,status:'completed',created_at:100,started_at:101,finished_at:102,config_sha256:hash,previous_id:'',diagnostic:null,...patch})
const config={mode:'native',base_dir:'/opt/opshub',http_port:80,https_port:443}
const prepared=()=>({server_id:server,attempt_id:id,token:'d'.repeat(64),expires_at:Math.floor(Date.now()/1000)+300,config_sha256:hash,previous_id:'',previous_status:'',config})
test('status only allows explicit new preparation after confirmed terminal evidence',()=>{
  for(const latest of [null,attempt(),attempt({status:'not_started',started_at:0})]) assert.equal(validateNativeStatus({server_id:server,can_prepare:true,reason:'ready',latest},server).can_prepare,true)
  for(const [status,started_at,finished_at,reason] of [['reserved',0,0,'active'],['dispatching',101,0,'active'],['needs_review',101,102,'needs_review'],['unknown',0,102,'unknown']]) {
    const latest=attempt({status,started_at,finished_at})
    assert.equal(validateNativeStatus({server_id:server,can_prepare:false,reason,latest},server).can_prepare,false)
    assert.throws(()=>validateNativeStatus({server_id:server,can_prepare:true,reason:'ready',latest},server))
  }
  assert.throws(()=>validateNativeStatus({server_id:server,can_prepare:true,reason:'ready'},server))
})
test('attempt times hashes and secret fields are strict',()=>{
  for(const patch of [{token:'secret'},{id:'bad'},{status:'ready'},{status:'reserved'},{created_at:0},{finished_at:0},{server_id:'b'.repeat(16)},{diagnostic:{}}]) assert.throws(()=>validateNativeAttempt(attempt(patch),server))
})
test('prepared response binds exact config target predecessor and short expiry',()=>{
  assert.deepEqual(validateNativePrepared(prepared(),server,config).config,config)
  for(const patch of [{server_id:'e'.repeat(16)},{token:'bad'},{previous_id:'e'.repeat(32),previous_status:'unknown'},{expires_at:1},{expires_at:Math.floor(Date.now()/1000)+600},{config:{...config,http_port:81}}]) assert.throws(()=>validateNativePrepared({...prepared(),...patch},server,config))
})
test('read and prepare use distinct endpoints without execution request',async()=>{
  const calls=[]
  const fetcher=async(url,init)=>{calls.push({url,init});return {ok:true,json:async()=>init.method==='GET'?{server_id:server,can_prepare:true,reason:'ready',latest:null}:prepared()}}
  await nativeSetupApi.status(server,undefined,fetcher)
  await nativeSetupApi.prepare(server,config,undefined,fetcher)
  assert.equal(calls[0].init.method,'GET');assert.match(calls[1].url,/native-setup\/prepare$/)
  assert.deepEqual(JSON.parse(calls[1].init.body),config)
})
test('persistent terminal receipt is bound to exact prepared attempt, not older success',async()=>{
  for(const patch of [{},{id:'f'.repeat(32)},{config_sha256:'f'.repeat(64)},{status:'dispatching',finished_at:0}]) {
    const seen=[]
    const run=createNativeSetupRun(server,{},async()=>({ok:true,body:new ReadableStream({start(c){c.enqueue(new TextEncoder().encode(JSON.stringify({type:'done',server_id:server,ok:true,error:'',setup_attempt:attempt(patch)})+'\n{"type":"end"}\n'));c.close()}})}),100,prepared())
    if(Object.keys(patch).length) await assert.rejects(run(e=>seen.push(e)),/结果未知/)
    else {await run(e=>seen.push(e)); assert.equal(seen[0].ok,true)}
  }
})
test('persistent diagnostic alone determines display and contradictory stage is rejected',async()=>{
  const early={schema_version:1,stage:'control',outcome:'not_started',directories:'not_attempted',common_config:'not_attempted',validation:'not_attempted',environment_save:'not_attempted'}
  const later={...early,stage:'mkdir',outcome:'needs_review',directories:'unknown'}
  assert.throws(()=>validateNativeAttempt(attempt({status:'needs_review',diagnostic:early}),server))
  assert.throws(()=>validateNativeAttempt(attempt({status:'not_started',started_at:0,diagnostic:later}),server))
  const make=(extra)=>createNativeSetupRun(server,{},async()=>({ok:true,body:new ReadableStream({start(c){c.enqueue(new TextEncoder().encode(JSON.stringify({type:'done',server_id:server,ok:false,error:'safe',setup_attempt:attempt({status:'needs_review',diagnostic:later}),...extra})+'\n{"type":"end"}\n'));c.close()}})}),100,prepared())
  await assert.rejects(make({setup_diagnostic:early})(()=>{}),/结果未知/)
  const seen=[]; await make({})(e=>seen.push(e)); assert.deepEqual(seen[0].setup_diagnostic,later)
})
test('independent record read is GET only and aborted late data cannot revive old evidence',async()=>{
  const calls=[];let resolve
  const controller=new AbortController()
  const reading=nativeSetupApi.status(server,controller.signal,(url,init)=>{calls.push({url,init});return new Promise(r=>{resolve=r})})
  controller.abort()
  await assert.rejects(reading)
  resolve({ok:true,json:async()=>({server_id:server,can_prepare:true,reason:'ready',latest:attempt()})})
  assert.equal(calls.length,1)
  assert.equal(calls[0].init.method,'GET')
  assert.equal(calls[0].url,`/api/servers/${server}/web/native-setup`)
  assert.equal(calls[0].init.body,undefined)
  await assert.rejects(nativeSetupApi.status(server,undefined,async()=>({ok:false})))
})
test('persisted needs-review and not-started diagnostics remain exact safe record evidence',()=>{
  const d={schema_version:1,stage:'control',outcome:'not_started',directories:'not_attempted',common_config:'not_attempted',validation:'not_attempted',environment_save:'not_attempted'}
  const raw={server_id:server,can_prepare:true,reason:'ready',latest:attempt({status:'not_started',started_at:0,diagnostic:d})}
  const value=validateNativeStatus(raw,server)
  assert.deepEqual(value.latest.diagnostic,d)
  value.latest.diagnostic.stage='preflight'
  assert.equal(raw.latest.diagnostic.stage,'control')
  assert.throws(()=>validateNativeStatus({...raw,latest:{...raw.latest,diagnostic:{...d,raw_log:'private'}}},server))
})
