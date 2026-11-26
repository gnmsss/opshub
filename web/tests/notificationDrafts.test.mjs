import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {createServer} from 'node:http'
import {providerIds,validateProviders,validateChannel,validateNotificationName,validateNotificationConfig,checkNotificationDraftReadiness,notificationDraftsApi,isNotificationDraftConflict,notificationDraftNextRevision} from '../src/notificationDrafts.mjs'
const channel={id:'a'.repeat(16),name:'synthetic',provider:'wecom',schema_version:1,revision:1,enabled:false,configured:true,created_at:1,updated_at:1}
const fixtures={smtp:{host:'smtp.example.invalid',port:465,tls_mode:'implicit',username:'synthetic',password:'synthetic',from:'a@example.invalid',to:['b@example.invalid']},aliyun_sms:{access_key_id:'synthetic',access_key_secret:'synthetic',sign_name:'示例',template_code:'SMS_test',phone_numbers:['13800000000'],template_params:{}},tencent_sms:{secret_id:'synthetic',secret_key:'synthetic',sign_name:'示例',sdk_app_id:'123',template_id:'123',region:'ap-guangzhou',phone_numbers:['13800000000'],template_params:[]},wecom:{webhook_key:'synthetic'},feishu:{webhook_token:'synthetic',signing_secret:'synthetic'},dingtalk:{access_token:'synthetic',signing_secret:'synthetic'},telegram:{bot_token:'123:synthetic',chat_id:'-123'}}
test('registry has exactly seven draft-only providers, never synthetic readiness',()=>{
 const providers=providerIds.map(id=>({id,category:id==='smtp'?'email':id.endsWith('_sms')?'sms':id,status:'planned',implemented:false,can_enable:false,adapter_implemented:true,schema_version:1}))
 assert.equal(validateProviders({providers}).length,7)
 assert.deepEqual(validateProviders({providers}).filter(p=>p.adapter_implemented).map(p=>p.id),['smtp','aliyun_sms','tencent_sms','wecom','feishu','dingtalk','telegram'])
 for(const patch of [{implemented:true},{can_enable:true},{status:'ready'},{schema_version:2},{config:{}},{secret:'leak'},{credential:'leak'}])assert.throws(()=>validateProviders({providers:[{...providers[0],...patch},...providers.slice(1)]}))
 assert.throws(()=>validateProviders({providers:providers.slice(1)}))
 for(const index of [0,1,2,3,4,5,6]){
  for(const bad of [undefined,null,0,1,'true',!providers[index].adapter_implemented]){
   const changed=structuredClone(providers);changed[index].adapter_implemented=bad
   assert.throws(()=>validateProviders({providers:changed}))
  }
 }
 const missing=structuredClone(providers);delete missing[1].adapter_implemented;assert.throws(()=>validateProviders({providers:missing}))
 for(const id of ['smtp','aliyun_sms','tencent_sms','wecom','feishu','dingtalk','telegram']){
  for(const patch of [{implemented:true},{can_enable:true},{status:'ready'}]){
   const future=providers.map(p=>p.id===id?{...p,...patch}:p);assert.throws(()=>validateProviders({providers:future}))
  }
 }
})
test('all seven complete typed configs accept synthetic data only in memory',()=>{
 for(const [provider,c] of Object.entries(fixtures)){assert.deepEqual(validateNotificationConfig(provider,c),c);assert.throws(()=>validateNotificationConfig(provider,{...c,extra:'x'}));const missing={...c};delete missing[Object.keys(c)[0]];assert.throws(()=>validateNotificationConfig(provider,missing))}
})
test('secret, recipient, endpoint and parameter boundaries reject malformed drafts',()=>{
 // Draft schema is intentionally broader than implicit-TLS/public-DNS adapter support.
 assert.equal(validateNotificationConfig('smtp',{...fixtures.smtp,tls_mode:'starttls',port:587}).tls_mode,'starttls')
 assert.equal(validateNotificationConfig('smtp',{...fixtures.smtp,host:'127.0.0.1'}).host,'127.0.0.1')
 for(const c of [{...fixtures.smtp,host:'https://smtp.example.invalid'},{...fixtures.smtp,password:'bad\nsecret'},{...fixtures.smtp,to:['a@example.invalid','a@example.invalid']},{...fixtures.smtp,from:'Name <a@example.invalid>'}])assert.throws(()=>validateNotificationConfig('smtp',c))
 assert.throws(()=>validateNotificationConfig('wecom',{webhook_key:'https://example.invalid'}))
 assert.throws(()=>validateNotificationConfig('feishu',{...fixtures.feishu,signing_secret:''}))
 assert.throws(()=>validateNotificationConfig('aliyun_sms',{...fixtures.aliyun_sms,template_params:{bad:'中'.repeat(86)}}))
 assert.throws(()=>validateNotificationConfig('tencent_sms',{...fixtures.tencent_sms,region:'elsewhere'}))
 assert.throws(()=>validateNotificationConfig('telegram',{...fixtures.telegram,chat_id:123}))
 assert.throws(()=>validateNotificationConfig('telegram',{...fixtures.telegram,chat_id:'@example'}))
 assert.throws(()=>validateNotificationConfig('telegram',{...fixtures.telegram,message_thread_id:1}))
 // Draft bounds deliberately do not claim adapter construction or sending readiness.
 assert.equal(validateNotificationConfig('telegram',{...fixtures.telegram,chat_id:'4503599627370496'}).chat_id,'4503599627370496')
})
test('read-only metadata rejects enabled, secrets, missing version and bad time',()=>{
 for(const bad of ['bad\u0085name','bad\ud800name','中'.repeat(22)])assert.throws(()=>validateNotificationName(bad))
 assert.deepEqual(validateChannel(channel),channel)
 for(const patch of [{enabled:true},{config:{}},{secret:'leak'},{revision:0},{schema_version:2},{updated_at:0}])assert.throws(()=>validateChannel({...channel,...patch}))
})
test('mock save and keep use independent ACK and exact CAS without secret reread',async()=>{
 const original=globalThis.fetch,calls=[]
 globalThis.fetch=async(url,o)=>{calls.push({url,body:JSON.parse(o.body)});return {ok:true,json:async()=>({ok:true,channel:{...channel,revision:calls.length}})}}
 try{
  await notificationDraftsApi.create({name:channel.name,provider:'wecom',config:fixtures.wecom})
  await notificationDraftsApi.update(channel,{name:channel.name,config_action:'keep'})
  assert.equal(calls[0].body.ack,'save-notification-draft-v1');assert.equal(calls[1].body.ack,'update-notification-draft-v1');assert.equal(calls[1].body.expected_revision,1);assert.equal('config'in calls[1].body,false)
  await assert.rejects(notificationDraftsApi.update(channel,{name:channel.name,config_action:'keep',config:fixtures.wecom}));assert.equal(calls.length,2)
 }finally{globalThis.fetch=original}
})
test('wrong channel receipt, duplicate list and ignored-abort late response fail closed',async()=>{
 const original=globalThis.fetch
 try{
  globalThis.fetch=async()=>({ok:true,json:async()=>({ok:true,channel:{...channel,provider:'telegram'}})})
  await assert.rejects(notificationDraftsApi.create({name:channel.name,provider:'wecom',config:fixtures.wecom}))
  globalThis.fetch=async()=>({ok:true,json:async()=>({channels:[channel,channel]})});await assert.rejects(notificationDraftsApi.list())
  let release;globalThis.fetch=()=>new Promise(resolve=>{release=resolve})
  const controller=new AbortController(),pending=notificationDraftsApi.list(controller.signal);controller.abort();await assert.rejects(pending);release({ok:true,json:async()=>({channels:[]})})
 }finally{globalThis.fetch=original}
})

const conflict = (method, patch={}) => ({draft_outcome:'not_applied_version_conflict_v1',error:'通知草稿已变化，请重新读取',
 channel_id:channel.id,expected_revision:1,method,...patch})
const conflictResponse=(body, options={})=>new Response(JSON.stringify(body),{status:409,
 headers:{'cache-control':'no-store','content-type':'application/json; charset=utf-8'},...options})

test('stale edit or delete has a confirmed refusal only for the exact bound draft; no automatic mutation',async()=>{
 const original=globalThis.fetch
 try{
  for(const method of ['PUT','DELETE']){
   const log=[]
   const current={...channel,name:'current',revision:2}
   globalThis.fetch=async(url,opts)=>{
    log.push([url,opts.method,opts.body?JSON.parse(opts.body):null,opts.redirect])
    if(opts.method==='GET'){
     return {ok:true,json:async()=>url.endsWith(channel.id)?{channel:current}:{channels:[current]}}
    }
    if(log.length===1)return conflictResponse(conflict(method))
    return {ok:true,json:async()=>({ok:true,channel:{...current,name:'next',revision:3}})}
   }
   const send=(row)=>method==='PUT'?notificationDraftsApi.update(row,{name:'next',config_action:'keep'}):notificationDraftsApi.remove(row)
   await assert.rejects(send(channel),isNotificationDraftConflict)
   assert.deepEqual(log.map(call=>call[1]),[method]) // the client never retries
   assert.equal(log[0][3],'error')
   assert.equal(log[0][2].expected_revision,1)
   assert.equal((await notificationDraftsApi.list())[0].revision,2)
   assert.deepEqual(log.map(call=>call[1]),[method,'GET'])
   // Only a new explicit selection may obtain a fresh individual revision.
   const reopened=await notificationDraftsApi.get(channel.id)
   await send(reopened)
   assert.deepEqual(log.map(call=>call[1]),[method,'GET','GET',method])
   assert.equal(log.at(-1)[2].expected_revision,2)
   assert.equal('config' in log.at(-1)[2],false)
  }
 }finally{globalThis.fetch=original}
})

test('generic, mismatched, redirected, interrupted, or malformed failures stay unknown',async()=>{
 const original=globalThis.fetch
 const send=(signal)=>notificationDraftsApi.remove(channel,signal)
 const unknown=e=>!isNotificationDraftConflict(e)
 try{
  for(const response of [
   conflictResponse({error:'conflict'}),
   conflictResponse(conflict('DELETE',{draft_outcome:'not_applied_conflict'})),
   conflictResponse(conflict('DELETE',{channel_id:'b'.repeat(16)})),
   conflictResponse(conflict('DELETE',{expected_revision:2})),
   conflictResponse(conflict('PUT')),
   conflictResponse(conflict('DELETE',{extra:'must-not-pass'})),
   conflictResponse(conflict('DELETE'),{status:503}),
   conflictResponse(conflict('DELETE'),{headers:{'content-type':'application/json; charset=utf-8'}}),
   conflictResponse(conflict('DELETE'),{headers:{'cache-control':'no-store','content-type':'text/plain'}}),
   Object.defineProperty(conflictResponse(conflict('DELETE')),'redirected',{value:true}),
   new Response('{',{status:409,headers:{'cache-control':'no-store','content-type':'application/json; charset=utf-8'}}),
  ]){
   globalThis.fetch=async()=>response
   await assert.rejects(send(),unknown)
  }
  globalThis.fetch=async()=>{throw Error('interrupted')}
  await assert.rejects(send(),unknown)
  const c=new AbortController()
  let settle, began
  const started=new Promise(resolve=>{began=resolve})
  globalThis.fetch=async()=>({ok:false,status:409,redirected:false,headers:conflictResponse(conflict('DELETE')).headers,
   json:()=>new Promise(resolve=>{settle=resolve;began()})})
  const pending=send(c.signal)
  await started
  c.abort()
  await assert.rejects(pending,unknown)
  settle(conflict('DELETE'))
 }finally{globalThis.fetch=original}
})

test('page discards old input and stays read-only until exact conflict reload is complete',()=>{
 const src=readFileSync(new URL('../src/pages/Notifications.tsx',import.meta.url),'utf8')
 assert.match(src,/clearSecrets\(\); clearConfirmation\(\); setError\(''\)/)
 assert.match(src,/if \(!alive.current \|\| generation !== epoch.current \|\| c.signal.aborted\) return\s+if \(isNotificationDraftConflict\(err\)\)/)
 const branch=src.split('if (isNotificationDraftConflict(err)) {')[1].split('} else {')[0]
 assert.match(branch,/draftWriteUncertain = false; setUncertain\(false\); setOpen\(false\); setBaseline\(null\); setName\(''\)/)
 assert.match(branch,/void load\(\)/)
 assert.doesNotMatch(branch,/notificationDraftsApi\.(create|update|remove)|submit\(/)
 assert.match(src,/setLoaded\(false\); setListError\(''\)/)
 assert.match(src,/if \(gate.current \|\| draftWriteUncertain \|\| !loaded\) return/)
})

test('edit preview uses only validated metadata and does not submit beyond the revision ceiling',async()=>{
 for (const provider of providerIds) assert.equal(notificationDraftNextRevision({...channel,provider,revision:24}),25)
 const max={...channel,revision:Number.MAX_SAFE_INTEGER}
 assert.equal(notificationDraftNextRevision({...channel,revision:max.revision-1}),max.revision)
 for(const invalid of [null,max,{...channel,revision:max.revision+1},{...channel,revision:0},{...channel,signing_secret:'synthetic'}]){
  assert.equal(notificationDraftNextRevision(invalid),null)
 }
 const old=globalThis.fetch
 let calls=0
 globalThis.fetch=async()=>{calls++;return {ok:true,json:async()=>({ok:true})}}
 try{
  await assert.rejects(notificationDraftsApi.update(max,{name:'name change',config_action:'keep'}))
  assert.equal(calls,0)
  // Reaching the revision ceiling does not take away valid explicit deletion.
  await notificationDraftsApi.remove(max)
  assert.equal(calls,1)
 }finally{globalThis.fetch=old}
})

test('confirmed edit shows the exact new revision and pre-warns without reading manual-test policy',()=>{
 const src=readFileSync(new URL('../src/pages/Notifications.tsx',import.meta.url),'utf8')
 assert.match(src,/mode === 'edit' \? notificationDraftNextRevision\(baseline\) : null/)
 assert.match(src,/mode === 'edit' && baseline && \(nextRevision !== null/)
 assert.match(src,/确认保存将更新版本 \$\{baseline.revision\} → \$\{nextRevision\}/)
 assert.match(src,/只改名称并保留原配置[\s\S]*如果手动测试授权固定到旧版本，旧授权不会自动沿用到新版本/)
 assert.match(src,/通知草稿版本 \$\{saved.revision\} 已保存/)
 assert.match(src,/if \(gate.current \|\| draftWriteUncertain \|\| !canConfirm\) return/)
 assert.doesNotMatch(src,/notificationTestsApi|test-capability|notification-tests\//)
})


test('canonical 16 KiB boundary applies before creating or replacing a draft',async()=>{
 const original=globalThis.fetch
 const draft=n=>({
  access_key_id:'A'.repeat(120),access_key_secret:'S'.repeat(n),sign_name:'n'.repeat(64),template_code:'SMS_'+'T'.repeat(64),
  phone_numbers:Array.from({length:10},(_,i)=>'1380000000'+i),
  template_params:Object.fromEntries(Array.from({length:10},(_,i)=>['p'.repeat(31)+i,'&'.repeat(256)])),
 })
 const fits=draft(137), tooLarge=draft(138)
 const fitted=size=>draft(137-size)
 // Independent normalization for this fixed synthetic vector, in which each
 // ampersand (one byte) will become six JSON bytes on the controller.
 for(const [c,wire,canonical] of [[fits,3584,16384],[tooLarge,3585,16385]]){
  const raw=JSON.stringify(c)
  assert.equal(Buffer.byteLength(raw),wire)
  assert.equal(Buffer.byteLength(raw.split('&').join('\\u0026')),canonical)
 }
 assert.deepEqual(validateNotificationConfig('aliyun_sms',fits),fits)
 assert.equal(checkNotificationDraftReadiness('aliyun_sms',fits).state,'local_ready')
 assert.throws(()=>validateNotificationConfig('aliyun_sms',tooLarge))
 assert.deepEqual(checkNotificationDraftReadiness('aliyun_sms',tooLarge),{state:'needs_correction',reason:'draft_fields'})
 const unicode=fitted(3)
 unicode.template_params['p'.repeat(31)+'0']='&'.repeat(255)+'x'
 unicode.sign_name='n'.repeat(61)+'\u2028'
 // One ampersand replaced by one ordinary byte: 5 bytes saved. Inserting
 // one literal 3-byte separator in place of 3 ASCII bytes adds 3 back.
 assert.equal(checkNotificationDraftReadiness('aliyun_sms',unicode).state,'local_ready')
 const limitWithUnicode=structuredClone(unicode)
 limitWithUnicode.access_key_secret+='S'.repeat(5)
 assert.equal(checkNotificationDraftReadiness('aliyun_sms',limitWithUnicode).state,'local_ready')
 limitWithUnicode.access_key_secret+='S'
 assert.throws(()=>validateNotificationConfig('aliyun_sms',limitWithUnicode))
 const row={...channel,provider:'aliyun_sms'}
 const sent=[]
 globalThis.fetch=async(path,opts)=>{
  sent.push([path,opts.method]);const revision=opts.method==='POST'?1:2
  return {ok:true,json:async()=>({ok:true,channel:{...row,revision}})}
 }
 try{
  await assert.rejects(notificationDraftsApi.create({name:row.name,provider:row.provider,config:tooLarge}))
  await assert.rejects(notificationDraftsApi.update(row,{name:row.name,config_action:'replace',config:tooLarge}))
  assert.deepEqual(sent,[])
  await notificationDraftsApi.create({name:row.name,provider:row.provider,config:fits})
  await notificationDraftsApi.update(row,{name:row.name,config_action:'replace',config:fits})
  assert.deepEqual(sent, [['/api/notification-channels','POST'],['/api/notification-channels/'+row.id,'PUT']])
 }finally{globalThis.fetch=original}
})


test('dedicated draft client fails closed on followed success for both read and credential-bearing create',async()=>{
 const original=globalThis.fetch,calls=[]
 try{
  globalThis.fetch=async(path,opts)=>{
   calls.push([path,opts.method,opts.redirect])
   return {ok:true,redirected:true,json(){assert.fail('followed result was parsed')}}
  }
  await assert.rejects(notificationDraftsApi.get(channel.id))
  await assert.rejects(notificationDraftsApi.create({name:channel.name,provider:'wecom',config:fixtures.wecom}))
  assert.deepEqual(calls,[
   ['/api/notification-channels/'+channel.id,'GET','error'],
   ['/api/notification-channels','POST','error'],
  ])
 }finally{globalThis.fetch=original}
})

test('dedicated draft client never follows actual synthetic local 307/308', {timeout: 5000}, async()=>{
 const original=globalThis.fetch,calls=[]
 const base='/api/notification-channels', scope=base+'/'+channel.id
 const routes=new Set([`GET ${base}`,`POST ${base}`,`PUT ${scope}`,`DELETE ${scope}`])
 let status=307, unexpected=0
 const server=createServer((req,res)=>{
  req.resume() // Inert markers only; do not inspect or retain request data.
  const actual=req.method+' '+req.url
  if(!routes.has(actual)){unexpected++;res.writeHead(404).end();return}
  calls.push([actual,status])
  res.writeHead(status,{Location:'/inert-fixture-path'}).end()
 })
 server.setTimeout(3000)
 await new Promise((resolve,reject)=>{
  server.once('error',reject)
  server.listen(0,'127.0.0.1',resolve)
 })
 try{
  const origin='http://127.0.0.1:'+server.address().port
  globalThis.fetch=(path,opts)=>original(new URL(path,origin),opts)
  for(status of [307,308]){
   await assert.rejects(notificationDraftsApi.list())
   await assert.rejects(notificationDraftsApi.create({name:channel.name,provider:'wecom',config:fixtures.wecom}),err=>!isNotificationDraftConflict(err))
   await assert.rejects(notificationDraftsApi.update(channel,{name:channel.name,config_action:'replace',config:fixtures.wecom}),err=>!isNotificationDraftConflict(err))
   await assert.rejects(notificationDraftsApi.remove(channel),err=>!isNotificationDraftConflict(err))
  }
  assert.deepEqual(calls,[...routes].map(route=>[route,307]).concat([...routes].map(route=>[route,308])))
  assert.equal(unexpected,0)
 }finally{
  globalThis.fetch=original
  await new Promise(resolve=>{server.close(resolve);server.closeAllConnections()})
 }
})
