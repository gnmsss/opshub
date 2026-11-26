import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { mysqlRestoreObservation, requestMySQLRestore } from '../src/mysqlRestoreObservation.mjs'

test('exit zero does not confirm restore, and error and interruption do not imply rollback', () => {
 const render = (http, ok, restore_outcome) => mysqlRestoreObservation(9,http,{ok,record_id:9,restore_outcome,error:'RAW PRIVATE ERROR'})
 for (const [http, ok, code, expected] of [
   [200,true,'command_exit_zero_unverified',/退出码为 0，恢复未核验/],
   [400,false,'not_dispatched',/未发起/],
   [400,false,'command_nonzero_partial_possible',/可能已有部分变更/],
   [502,false,'unknown',/结果未确认/],
 ]) {
   const state = render(http,ok,code)
   assert.equal(state.status,code)
   assert.match(state.title,expected)
   assert.doesNotMatch(state.title+state.detail,/RAW PRIVATE ERROR|恢复完成/)
 }
 for (const bad of [{ok:true},{ok:true,record_id:8,restore_outcome:'command_exit_zero_unverified'},
   {ok:true,record_id:9,restore_outcome:'toString'},{ok:false,record_id:9,restore_outcome:'command_exit_zero_unverified'}]) {
   assert.equal(mysqlRestoreObservation(9,200,bad).status,'unknown')
 }
 assert.equal(render(500,false,'not_dispatched').status,'unknown')
})

test('restore transport issues and old receipts never produce an automatic retry', async () => {
 const calls=[]
 const send=async (url, opts)=>{calls.push({url,opts}); throw Error('synthetic lost reply')}
 const out=await requestMySQLRestore(27,send)
 assert.equal(out.status,'unknown'); assert.match(out.detail,/不要直接重试/)
 assert.deepEqual(calls,[{url:'/api/backup/records/27/restore',opts:{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error'}}])
 assert.equal((await requestMySQLRestore(0,send)).status,'unknown')
 assert.equal(calls.length,1)
 const old=await requestMySQLRestore(27,async()=>({status:200,json:async()=>({ok:true})}))
 assert.equal(old.status,'unknown')
 const page=readFileSync(new URL('../src/pages/Backups.tsx',import.meta.url),'utf8')
 assert.match(page,/if \(r\.kind === 'mysql'\) \{\s+const observed = await requestMySQLRestore\(r\.id\)/)
})
