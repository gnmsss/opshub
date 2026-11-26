import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {checkNotificationDraftReadiness, summarizeNotificationDraftReadiness,providerIds} from '../src/notificationDrafts.mjs'

const fixtures=JSON.parse(readFileSync(new URL('../../internal/server/notifications/testdata/draft_readiness.json',import.meta.url),'utf8'))
test('local-only form result agrees with all seven synthetic constructor fixtures',()=>{
 const saved=globalThis.fetch;let calls=0
 globalThis.fetch=()=>{calls++;throw Error('no browser request is permitted')}
 try{
  assert.ok(fixtures.length>=20)
  const ready=new Set()
  for(const c of fixtures){
   const copy=structuredClone(c.config)
   const checked=checkNotificationDraftReadiness(c.provider,c.config)
   assert.deepEqual(checked,{state:c.reason==='syntax_only'?'local_ready':'needs_correction',reason:c.reason},c.name)
   assert.deepEqual(c.config,copy,c.name)
   if(c.reason==='syntax_only')ready.add(c.provider)
  }
  assert.deepEqual([...ready],providerIds)
  assert.deepEqual(checkNotificationDraftReadiness('webhook',{secret:'LEAK-SYNTH'}),{state:'needs_correction',reason:'draft_fields'})
  assert.equal(calls,0)
 }finally{globalThis.fetch=saved}
})
test('provider presence uses only a confirmed metadata snapshot, never stale rows',()=>{
 const row=(id,provider)=>({id,name:'metadata only',provider,schema_version:1,revision:1,enabled:false,configured:true,created_at:1,updated_at:1})
 const input=[row('aaaa1111bbbb2222','smtp'),row('aaaa1111bbbb3333','smtp'),row('aaaa1111bbbb4444','wecom')]
 let summaries=summarizeNotificationDraftReadiness(input,false)
 assert.deepEqual(summaries,providerIds.map(provider=>({provider,state:'not_checked',count:null})))
 summaries=summarizeNotificationDraftReadiness(input,true)
 for(const result of summaries){
  const count=result.provider==='smtp'?2:result.provider==='wecom'?1:0
  assert.deepEqual(result,{provider:result.provider,state:count?'saved_disabled':'not_configured',count})
 }
 assert.deepEqual(summarizeNotificationDraftReadiness([],true),providerIds.map(provider=>({provider,state:'not_configured',count:0})))
 assert.deepEqual(summarizeNotificationDraftReadiness([{...input[0],config:{secret:'LEAK-SYNTH'}}],true),providerIds.map(provider=>({provider,state:'not_checked',count:null})))
 assert.deepEqual(summarizeNotificationDraftReadiness([input[0],input[0]],true),providerIds.map(provider=>({provider,state:'not_checked',count:null})))
})
