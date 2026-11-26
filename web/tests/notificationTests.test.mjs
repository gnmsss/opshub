import test from 'node:test'
import {readFileSync} from 'node:fs'
import {createServer} from 'node:http'
import assert from 'node:assert/strict'
import {FIXED_TEST_TEXT,FIXED_TEST_SUBJECT,validateTestCapability,validateTestRecord,validateTestReadRecord,notificationTestsApi} from '../src/notificationTests.mjs'
const now=Math.floor(Date.now()/1000)
const emptySMS={sms_recipient_hint:'',sms_sign_name:'',sms_template_code:'',sms_params_json:'',sms_sdk_app_id:'',sms_region:''}
const cap={...emptySMS,enabled:true,authorized:true,available:true,halted:false,provider:'wecom',channel_id:'a'.repeat(16),channel_revision:2,target_label:'合成测试群',target_hint:'synthetic-only',fixed_text:FIXED_TEST_TEXT,fixed_subject:'',smtp_recipient_hint:''}
const record={...emptySMS,id:'b'.repeat(32),sequence:1,actor_id:7,provider:'wecom',channel_id:cap.channel_id,channel_revision:2,target_label:cap.target_label,target_hint:cap.target_hint,smtp_recipient_hint:'',status:'prepared',reason:'awaiting_confirmation',created_at:now,expires_at:now+300,started_at:0,finished_at:0}
const preview={record,confirmation_token:'c'.repeat(64),expires_at:now+300}
test('deployment test capability is not global admin or production readiness',()=>{
 assert.equal(validateTestCapability({capability:cap}).authorized,true)
 assert.equal(validateTestCapability({capability:{...cap,enabled:false,available:false}}).available,false)
 for(const patch of [{provider:'smtp'},{fixed_text:'other'},{halted:true},{enabled:false},{authorized:false},{secret:'leak'},{target_label:' x '},{target_hint:'中'.repeat(41)}])assert.throws(()=>validateTestCapability({capability:{...cap,...patch}}))
 assert.equal(validateTestCapability({capability:{...cap,authorized:false,available:false,channel_id:'',channel_revision:0,target_label:'',target_hint:''}}).authorized,false)
})
test('record statuses reasons times and private fields are strictly checked',()=>{
 assert.equal(validateTestRecord(record).status,'prepared')
 for(const patch of [{status:'accepted',reason:'provider_accepted'},{reason:'provider_accepted'},{expires_at:now+301},{started_at:now},{confirmation_token:'leak'},{status:['prepared']},{provider:undefined},{provider:['wecom']},{provider:'smtp'}])assert.throws(()=>validateTestRecord({...record,...patch}))
 assert.equal(validateTestRecord({...record,status:'accepted',reason:'provider_accepted',started_at:now,finished_at:now+1}).status,'accepted')
 assert.equal(validateTestRecord({...record,status:'not_attempted',reason:'preflight_rejected',finished_at:now+1}).status,'not_attempted')
})
test('Feishu uses only its exact ACKs and mixed history keeps original providers',async()=>{
 const original=globalThis.fetch,calls=[]
 const feishuCap={...cap,provider:'feishu'},feishuRecord={...record,provider:'feishu'},feishuPreview={...preview,record:feishuRecord}
 assert.equal(validateTestCapability({capability:feishuCap}).provider,'feishu')
 try{
  globalThis.fetch=async(url,o)=>{calls.push(JSON.parse(o.body));return {ok:true,json:async()=>url.endsWith('/preview')?feishuPreview:{record:{...feishuRecord,status:'accepted',reason:'provider_accepted',started_at:now,finished_at:now+1}}}}
  const p=await notificationTestsApi.preview(feishuCap,7);await notificationTestsApi.execute(p)
  assert.equal(calls[0].ack,'preview-feishu-test-v1');assert.equal(calls[1].ack,'send-feishu-test-v1');assert.equal(calls.length,2)
  globalThis.fetch=async()=>({ok:true,json:async()=>({records:[{...feishuRecord,id:'d'.repeat(32),sequence:2},record]})})
  assert.deepEqual((await notificationTestsApi.list()).records.map(r=>r.provider),['feishu','wecom'])
 }finally{globalThis.fetch=original}
})
test('DingTalk exact ACKs and all three frozen history providers remain isolated',async()=>{
 const original=globalThis.fetch,calls=[]
 const c={...cap,provider:'dingtalk'},r={...record,provider:'dingtalk'},p={...preview,record:r}
 try{
  assert.equal(validateTestCapability({capability:c}).provider,'dingtalk')
  globalThis.fetch=async(url,o)=>{calls.push(JSON.parse(o.body));return {ok:true,json:async()=>url.endsWith('/preview')?p:{record:{...r,status:'accepted',reason:'provider_accepted',started_at:now,finished_at:now+1}}}}
  await notificationTestsApi.execute(await notificationTestsApi.preview(c,7))
  assert.equal(calls[0].ack,'preview-dingtalk-test-v1');assert.equal(calls[1].ack,'send-dingtalk-test-v1');assert.equal(calls.length,2)
  globalThis.fetch=async()=>({ok:true,json:async()=>({records:[{...r,id:'e'.repeat(32),sequence:3},{...record,provider:'feishu',id:'d'.repeat(32),sequence:2},record]})})
  assert.deepEqual((await notificationTestsApi.list()).records.map(x=>x.provider),['dingtalk','feishu','wecom'])
  for(const wrong of ['wecom','feishu']){
   globalThis.fetch=async()=>({ok:true,json:async()=>({...p,record:{...r,provider:wrong}})})
   await assert.rejects(notificationTestsApi.preview(c,7))
   globalThis.fetch=async()=>({ok:true,json:async()=>({record:{...r,provider:wrong,status:'accepted',reason:'provider_accepted',started_at:now,finished_at:now+1}})})
   await assert.rejects(notificationTestsApi.execute(p));await assert.rejects(notificationTestsApi.get(r))
  }
  let count=0;globalThis.fetch=async()=>{count++;throw Error('must not fetch')}
  await assert.rejects(notificationTestsApi.preview({...c,available:false},7));assert.equal(count,0)
  assert.throws(()=>validateTestCapability({capability:{...c,provider:'smtp'}}))
 }finally{globalThis.fetch=original}
})
test('Telegram exact ACK and four-provider history reject cross-provider receipts',async()=>{
 const original=globalThis.fetch,calls=[]
 const c={...cap,provider:'telegram'},r={...record,provider:'telegram'},p={...preview,record:r}
 try{
  assert.equal(validateTestCapability({capability:c}).provider,'telegram')
  globalThis.fetch=async(url,o)=>{calls.push(JSON.parse(o.body));return {ok:true,json:async()=>url.endsWith('/preview')?p:{record:{...r,status:'accepted',reason:'provider_accepted',started_at:now,finished_at:now+1}}}}
  await notificationTestsApi.execute(await notificationTestsApi.preview(c,7))
  assert.equal(calls[0].ack,'preview-telegram-test-v1');assert.equal(calls[1].ack,'send-telegram-test-v1');assert.equal(calls.length,2)
  const providers=['telegram','dingtalk','feishu','wecom']
  globalThis.fetch=async()=>({ok:true,json:async()=>({records:providers.map((provider,i)=>({...record,provider,id:(i+1).toString(16).repeat(32),sequence:4-i}))})})
  assert.deepEqual((await notificationTestsApi.list()).records.map(x=>x.provider),providers)
  for(const wrong of providers.slice(1)){
   globalThis.fetch=async()=>({ok:true,json:async()=>({...p,record:{...r,provider:wrong}})})
   await assert.rejects(notificationTestsApi.preview(c,7))
   globalThis.fetch=async()=>({ok:true,json:async()=>({record:{...r,provider:wrong,status:'accepted',reason:'provider_accepted',started_at:now,finished_at:now+1}})})
   await assert.rejects(notificationTestsApi.execute(p));await assert.rejects(notificationTestsApi.get(r))
  }
  let count=0;globalThis.fetch=async()=>{count++;throw Error('must not fetch')}
  await assert.rejects(notificationTestsApi.preview({...c,available:false},7));assert.equal(count,0)
  for(const provider of ['smtp','aliyun_sms','tencent_sms',['telegram']])assert.throws(()=>validateTestCapability({capability:{...c,provider}}))
  assert.throws(()=>validateTestCapability({capability:{...c,chat_id:'123'}}))
 }finally{globalThis.fetch=original}
})
test('SMTP fixed subject derived recipient mask and fifth provider are exact',async()=>{
 const original=globalThis.fetch,calls=[]
 const c={...cap,provider:'smtp',fixed_subject:FIXED_TEST_SUBJECT,smtp_recipient_hint:'a***@e***'},r={...record,provider:'smtp',smtp_recipient_hint:c.smtp_recipient_hint},p={...preview,record:r}
 try{
  assert.equal(validateTestCapability({capability:c}).provider,'smtp')
  for(const patch of [{fixed_subject:''},{fixed_subject:'arbitrary'},{smtp_recipient_hint:''},{smtp_recipient_hint:'alice@example.com'},{smtp_recipient_hint:'a***@E***'},{smtp_recipient_hint:undefined},{smtp_host:'secret'}])assert.throws(()=>validateTestCapability({capability:{...c,...patch}}))
  for(const patch of [{fixed_subject:FIXED_TEST_SUBJECT},{fixed_subject:undefined},{smtp_recipient_hint:'a***@e***'},{smtp_recipient_hint:undefined}])assert.throws(()=>validateTestCapability({capability:{...cap,...patch}}))
  assert.equal(validateTestCapability({capability:{...c,available:false,smtp_recipient_hint:''}}).available,false)
  for(const smtp_recipient_hint of ['',undefined,'alice@example.com'])assert.throws(()=>validateTestRecord({...r,smtp_recipient_hint}))
  globalThis.fetch=async(url,o)=>{calls.push(JSON.parse(o.body));return {ok:true,json:async()=>url.endsWith('/preview')?p:{record:{...r,status:'accepted',reason:'provider_accepted',started_at:now,finished_at:now+1}}}}
  await notificationTestsApi.execute(await notificationTestsApi.preview(c,7))
  assert.equal(calls[0].ack,'preview-smtp-test-v1');assert.equal(calls[1].ack,'send-smtp-test-v1');assert.equal(calls.length,2)
  for(const patch of [{smtp_recipient_hint:'b***@e***'},...['wecom','feishu','dingtalk','telegram'].map(provider=>({provider,smtp_recipient_hint:''}))]){
   globalThis.fetch=async()=>({ok:true,json:async()=>({...p,record:{...r,...patch}})})
   await assert.rejects(notificationTestsApi.preview(c,7))
   globalThis.fetch=async()=>({ok:true,json:async()=>({record:{...r,...patch,status:'accepted',reason:'provider_accepted',started_at:now,finished_at:now+1}})})
   await assert.rejects(notificationTestsApi.execute(p));await assert.rejects(notificationTestsApi.get(r))
  }
  const providers=['smtp','telegram','dingtalk','feishu','wecom']
  globalThis.fetch=async()=>({ok:true,json:async()=>({records:providers.map((provider,i)=>({...record,provider,smtp_recipient_hint:provider==='smtp'?c.smtp_recipient_hint:'',id:(i+1).toString(16).repeat(32),sequence:5-i}))})})
  assert.deepEqual((await notificationTestsApi.list()).records.map(x=>x.provider),providers)
  let count=0;globalThis.fetch=async()=>{count++;throw Error('must not fetch')}
  await assert.rejects(notificationTestsApi.preview({...c,available:false,smtp_recipient_hint:''},7));assert.equal(count,0)
 }finally{globalThis.fetch=original}
})
test('Aliyun SMS requires canonical fixed template fields and exact frozen receipt',async()=>{
 const original=globalThis.fetch,calls=[]
 const sms={sms_recipient_hint:'138****1234',sms_sign_name:'OpsHub测试',sms_template_code:'SMS_TEST1',sms_params_json:'{"app":"OpsHub","purpose":"测试"}'}
 const c={...cap,...sms,provider:'aliyun_sms',fixed_text:''},r={...record,...sms,provider:'aliyun_sms'},p={...preview,record:r}
 try{
  assert.equal(validateTestCapability({capability:c}).provider,'aliyun_sms');assert.equal(validateTestRecord({...r,sms_params_json:'{}'}).sms_params_json,'{}')
  assert.throws(()=>validateTestRecord({...r,sms_sign_name:'\uFFFD'}))
  for(const patch of [{fixed_text:FIXED_TEST_TEXT},{sms_recipient_hint:'128****1234'},{sms_recipient_hint:'13800001234'},{sms_sign_name:' bad '},{sms_sign_name:'中'.repeat(22)},{sms_template_code:'OTHER'},{sms_params_json:'{"a":"secret"}'},{sms_params_json:'{"a":["test"]}'},{sms_params_json:'{"b":"test","a":"OpsHub"}'},{sms_params_json:'{"a":"test", "a":"test"}'},{sms_params_json:'{"a":"\\u6d4b\\u8bd5"}'},{sms_params_json:'null'},{sms_params_json:'[]'},{sms_params_json:JSON.stringify(Object.fromEntries(Array.from({length:11},(_,i)=>['k'+i,'test'])))}])assert.throws(()=>validateTestCapability({capability:{...c,...patch}}))
  for(const key of Object.keys(sms)){
   assert.throws(()=>validateTestCapability({capability:{...c,[key]:undefined}}));assert.throws(()=>validateTestRecord({...r,[key]:''}));assert.throws(()=>validateTestRecord({...record,[key]:sms[key]}))
  }
  assert.equal(validateTestCapability({capability:{...c,...emptySMS,available:false}}).available,false)
  globalThis.fetch=async(url,o)=>{calls.push(JSON.parse(o.body));return {ok:true,json:async()=>url.endsWith('/preview')?p:{record:{...r,status:'accepted',reason:'provider_accepted',started_at:now,finished_at:now+1}}}}
  await notificationTestsApi.execute(await notificationTestsApi.preview(c,7));assert.equal(calls[0].ack,'preview-aliyun_sms-test-v1');assert.equal(calls[1].ack,'send-aliyun_sms-test-v1');assert.equal(calls.length,2)
  for(const patch of [{sms_recipient_hint:'139****5678'},{sms_sign_name:'另一签名'},{sms_template_code:'SMS_TEST2'},{sms_params_json:'{"app":"test"}'},{provider:'wecom',...emptySMS}]){
   globalThis.fetch=async()=>({ok:true,json:async()=>({...p,record:{...r,...patch}})})
   await assert.rejects(notificationTestsApi.preview(c,7))
   globalThis.fetch=async()=>({ok:true,json:async()=>({record:{...r,...patch,status:'accepted',reason:'provider_accepted',started_at:now,finished_at:now+1}})})
   await assert.rejects(notificationTestsApi.execute(p));await assert.rejects(notificationTestsApi.get(r))
  }
  let count=0;globalThis.fetch=async()=>{count++;throw Error('must not fetch')};await assert.rejects(notificationTestsApi.preview({...c,...emptySMS,available:false},7));assert.equal(count,0)
 }finally{globalThis.fetch=original}
})
test('Tencent SMS preserves numeric strings ordered arrays and all six frozen fields',async()=>{
 const original=globalThis.fetch,calls=[]
 const sms={sms_recipient_hint:'139****5678',sms_sign_name:'OpsHub测试',sms_template_code:'00012345678901234567890123456789',sms_params_json:'["测试","OpsHub","test"]',sms_sdk_app_id:'0001400000000',sms_region:'ap-guangzhou'}
 const c={...cap,...sms,provider:'tencent_sms',fixed_text:''},r={...record,...sms,provider:'tencent_sms'},p={...preview,record:r}
 try{
  assert.equal(validateTestRecord(r).sms_template_code,sms.sms_template_code)
  assert.equal(validateTestRecord({...r,sms_params_json:'[]'}).sms_params_json,'[]')
  for(const patch of [{fixed_text:FIXED_TEST_TEXT},{sms_template_code:123},{sms_template_code:'SMS_A'},{sms_template_code:'1'.repeat(33)},{sms_sdk_app_id:1400000},{sms_sdk_app_id:''},{sms_region:['ap-guangzhou']},{sms_region:'ap-shanghai'},{sms_params_json:'{}'},{sms_params_json:'["secret"]'},{sms_params_json:'["test", "OpsHub"]'},{sms_params_json:JSON.stringify(Array(11).fill('test'))}])assert.throws(()=>validateTestCapability({capability:{...c,...patch}}))
  for(const key of Object.keys(sms)){assert.throws(()=>validateTestRecord({...r,[key]:''}));assert.throws(()=>validateTestRecord({...r,[key]:undefined}));assert.throws(()=>validateTestRecord({...record,[key]:sms[key]}))}
  assert.throws(()=>validateTestRecord({...r,provider:'aliyun_sms',sms_template_code:'SMS_A',sms_sdk_app_id:'',sms_region:''}))
  assert.throws(()=>validateTestRecord({...r,sms_params_json:'{"app":"test"}'}))
  globalThis.fetch=async(url,o)=>{calls.push(JSON.parse(o.body));return {ok:true,json:async()=>url.endsWith('/preview')?p:{record:{...r,status:'accepted',reason:'provider_accepted',started_at:now,finished_at:now+1}}}}
  await notificationTestsApi.execute(await notificationTestsApi.preview(c,7));assert.equal(calls[0].ack,'preview-tencent_sms-test-v1');assert.equal(calls[1].ack,'send-tencent_sms-test-v1');assert.equal(calls.length,2)
  for(const patch of [{sms_recipient_hint:'138****1234'},{sms_sign_name:'其他'},{sms_template_code:'1'},{sms_params_json:'["OpsHub","测试","test"]'},{sms_sdk_app_id:'1400000001'},{sms_region:'ap-beijing'},{provider:'aliyun_sms',sms_template_code:'SMS_A',sms_params_json:'{}',sms_sdk_app_id:'',sms_region:''}]){
   globalThis.fetch=async()=>({ok:true,json:async()=>({...p,record:{...r,...patch}})});await assert.rejects(notificationTestsApi.preview(c,7))
   globalThis.fetch=async()=>({ok:true,json:async()=>({record:{...r,...patch,status:'accepted',reason:'provider_accepted',started_at:now,finished_at:now+1}})});await assert.rejects(notificationTestsApi.execute(p));await assert.rejects(notificationTestsApi.get(r))
  }
  let count=0;globalThis.fetch=async()=>{count++;throw Error('must not fetch')};await assert.rejects(notificationTestsApi.preview({...c,...emptySMS,available:false},7));assert.equal(count,0)
  assert.throws(()=>validateTestCapability({capability:{...cap,provider:'other'}}))
 }finally{globalThis.fetch=original}
})
test('provider mismatch never creates a confirmation or accepts unrelated result',async()=>{
 const original=globalThis.fetch
 try{
  globalThis.fetch=async()=>({ok:true,json:async()=>({...preview,record:{...record,provider:'feishu'}})})
  await assert.rejects(notificationTestsApi.preview(cap,7))
  globalThis.fetch=async()=>({ok:true,json:async()=>({record:{...record,provider:'feishu',status:'accepted',reason:'provider_accepted',started_at:now,finished_at:now+1}})})
  await assert.rejects(notificationTestsApi.execute(preview));await assert.rejects(notificationTestsApi.get(record))
  let calls=0;globalThis.fetch=async()=>{calls++;throw Error('must not fetch')}
  await assert.rejects(notificationTestsApi.preview({...cap,provider:'feishu',available:false},7));assert.equal(calls,0)
 }finally{globalThis.fetch=original}
})
test('preview binds actor channel revision target and exact fixed test purpose',async()=>{
 const original=globalThis.fetch;let sent
 try{
  globalThis.fetch=async(url,o)=>{sent={url,body:JSON.parse(o.body)};return {ok:true,json:async()=>preview}}
  assert.equal((await notificationTestsApi.preview(cap,7)).record.id,record.id)
  assert.deepEqual(sent.body,{channel_id:cap.channel_id,expected_revision:2,ack:'preview-wecom-test-v1'})
  for(const patch of [{actor_id:8},{channel_revision:3},{target_hint:'different'}]){
   globalThis.fetch=async()=>({ok:true,json:async()=>({...preview,record:{...record,...patch}})})
   await assert.rejects(notificationTestsApi.preview(cap,7))
  }
 }finally{globalThis.fetch=original}
})
test('execute is one explicit request and accepts only original identity receipt',async()=>{
 const original=globalThis.fetch;let calls=0
 try{
  globalThis.fetch=async(url,o)=>{calls++;assert.equal(url,'/api/notification-tests/'+record.id+'/execute');assert.deepEqual(JSON.parse(o.body),{confirmation_token:preview.confirmation_token,ack:'send-wecom-test-v1'});return {ok:true,json:async()=>({record:{...record,status:'accepted',reason:'provider_accepted',started_at:now,finished_at:now+1}})}}
  assert.equal((await notificationTestsApi.execute(preview)).status,'accepted');assert.equal(calls,1)
  globalThis.fetch=async()=>({ok:true,json:async()=>({record:{...record,id:'d'.repeat(32)}})})
  await assert.rejects(notificationTestsApi.execute(preview))
 }finally{globalThis.fetch=original}
})
test('late aborted response cannot turn unknown into accepted or cause retry',async()=>{
 const original=globalThis.fetch;let release,calls=0
 try{
  globalThis.fetch=()=>{calls++;return new Promise(resolve=>{release=resolve})}
  const c=new AbortController(),pending=notificationTestsApi.execute(preview,c.signal);c.abort();await assert.rejects(pending)
  release({ok:true,json:async()=>({record:{...record,status:'accepted',reason:'provider_accepted',started_at:now,finished_at:now+1}})})
  await Promise.resolve();assert.equal(calls,1)
 }finally{globalThis.fetch=original}
})
test('history descending cursor and detail immutable identity reject unrelated success',async()=>{
 const original=globalThis.fetch
 try{
  globalThis.fetch=async()=>({ok:true,json:async()=>({records:[record,record]})});await assert.rejects(notificationTestsApi.list())
  globalThis.fetch=async()=>({ok:true,json:async()=>({records:[record],next_before:2})});await assert.rejects(notificationTestsApi.list())
  globalThis.fetch=async()=>({ok:true,json:async()=>({records:[record],next_before:1})});await assert.rejects(notificationTestsApi.list())
  globalThis.fetch=async()=>({ok:true,json:async()=>({records:[{...record,sequence:2},record]})});await assert.rejects(notificationTestsApi.list())
  const page=Array.from({length:50},(_,i)=>({...record,id:(i+1).toString(16).padStart(32,'0'),sequence:50-i}))
  globalThis.fetch=async()=>({ok:true,json:async()=>({records:page,next_before:1})});assert.equal((await notificationTestsApi.list()).records.length,50)
  globalThis.fetch=async()=>({ok:true,json:async()=>({record:{...record,channel_id:'f'.repeat(16)}})});await assert.rejects(notificationTestsApi.get(record))
 }finally{globalThis.fetch=original}
})

const notRecorded={dispatch:'not_recorded',provider_outcome:'not_recorded',delivery:'not_recorded'}
const claim={...notRecorded,dispatch:'local_claim_recorded'}
const finished=(status,reason)=>({...record,status,reason,started_at:now,finished_at:now+1})
const accepted=finished('accepted','provider_accepted')
test('historical read evidence stays stricter than legacy status but preserves older responses',()=>{
 assert.equal(validateTestReadRecord(record).attempt_evidence,undefined)
 assert.deepEqual(validateTestReadRecord({...accepted,attempt_evidence:notRecorded}).attempt_evidence,notRecorded)
 assert.deepEqual(validateTestReadRecord({...accepted,attempt_evidence:{...claim,provider_outcome:'accepted'}}).attempt_evidence,{...claim,provider_outcome:'accepted'})
 for(const [status,reason] of [['rejected','provider_rejected'],['unknown','process_interrupted']]){
  assert.equal(validateTestReadRecord({...finished(status,reason),attempt_evidence:{...claim,provider_outcome:status}}).attempt_evidence.provider_outcome,status)
 }
 for(const row of [{...record,status:'sending',reason:'dispatch_started',started_at:now},finished('not_attempted','preflight_rejected')]){
  assert.deepEqual(validateTestReadRecord({...row,attempt_evidence:claim}).attempt_evidence,claim)
 }
 assert.throws(()=>validateTestRecord({...accepted,attempt_evidence:notRecorded}))
 for(const evidence of [null,undefined,{}, {...notRecorded,delivery:'delivered'}, {...notRecorded,receipt_id:'secret'}, {...notRecorded,dispatch:'sent'}, {...notRecorded,provider_outcome:'accepted'}, {...claim,provider_outcome:'rejected'}]){
  assert.throws(()=>validateTestReadRecord({...accepted,attempt_evidence:evidence}))
 }
 assert.throws(()=>validateTestReadRecord({...record,attempt_evidence:claim}))
 assert.throws(()=>validateTestReadRecord({...record,status:'sending',reason:'dispatch_started',started_at:now,attempt_evidence:{...claim,provider_outcome:'accepted'}}))
})
test('manual read evidence is fixed same origin, individually bound and discarded if superseded',async()=>{
 const original=globalThis.fetch;const calls=[]
 try{
  const projected={...accepted,attempt_evidence:notRecorded}
  globalThis.fetch=async(url,o)=>{calls.push([url,o]);return {ok:true,json:async()=>url.endsWith(record.id)?{record:projected}:{records:[projected]}}}
  const page=await notificationTestsApi.list()
  assert.deepEqual((await notificationTestsApi.get(page.records[0])).attempt_evidence,notRecorded)
  assert.equal(calls.length,2)
  assert.equal(calls[1][0],'/api/notification-tests/'+record.id)
  for(const [,o] of calls){assert.equal(o.method,'GET');assert.equal(o.body,undefined);assert.equal(o.credentials,'same-origin');assert.equal(o.redirect,'error')}
  for(const response of [{record:projected,token:'leak'},{record:{...projected,actor_id:8}},{record:{...projected,target_hint:'other'}},{record:{...projected,channel_revision:3}}]){
   globalThis.fetch=async()=>({ok:true,json:async()=>response})
   await assert.rejects(notificationTestsApi.get(record))
  }
  for(const status of [401,403,404,503]){
   globalThis.fetch=async()=>({ok:false,status,json(){assert.fail('must not parse server error')}})
   await assert.rejects(notificationTestsApi.get(record))
  }
  let release;const c=new AbortController();globalThis.fetch=()=>new Promise(resolve=>{release=resolve})
  const pending=notificationTestsApi.get(record,c.signal);c.abort();await assert.rejects(pending)
  release({ok:true,json:async()=>({record:projected})})
 }finally{globalThis.fetch=original}
})
test('detail cannot reuse send summary or legacy status and is invalidated with read history or access',()=>{
 const page=readFileSync(new URL('../src/components/NotificationTestPanel.tsx',import.meta.url),'utf8')
 const view=page.slice(page.indexOf('function AttemptFacts'),page.indexOf('export default'))
 assert.match(view,/record.attempt_evidence/);assert.match(view,/不证明请求已经发出/);assert.match(view,/无法确认接收或已读/)
 assert.match(view,/record.smtp_recipient_hint \|\| record.sms_recipient_hint/);assert.doesNotMatch(view,/sms_params_json|sms_template|record.status|execute\(/)
 for(const handler of ['history','capability'])assert.match(page,new RegExp('const '+handler+' = async[^{]+[{]\\s*clearDetail\\('))
 const read=page.slice(page.indexOf('const inspect'),page.indexOf('const close'))
 assert.match(read,/detailControl.current === c && !c.signal.aborted/);assert.match(read,/if \(currentRequest\(\)\) setDetail/);assert.doesNotMatch(read,/setResult|setUncertain|execute/)
 assert.match(page,/onCancel=\{clearDetail\}/);assert.doesNotMatch(page,/setInterval/)
 assert.match(page,/historyControl.current\?\.abort\(\); historyControl.current = null/)
 assert.match(page,/clearDetail\(\); setRecords\(\[\]\); setHistoryError/)
 assert.match(page,/!current.authorized \|\| old && old.actor !== who/)
 assert.match(page,/查看测试证据/)
})

test('SMS receipt is opt-in and sends only the opaque original attempt over the same-origin route',async()=>{
 const original=globalThis.fetch,calls=[]
 const sms={...emptySMS,sms_recipient_hint:'138****8000',sms_sign_name:'部署测试',sms_template_code:'SMS_demo',sms_params_json:'{"app":"OpsHub"}'}
 const c={...cap,...sms,provider:'aliyun_sms',fixed_text:'',sms_receipt_lookup:true}
 const r={...record,...sms,provider:'aliyun_sms',status:'accepted',reason:'provider_accepted',started_at:now,finished_at:now+1}
 try{
  assert.equal(validateTestCapability({capability:c}).sms_receipt_lookup,true)
  for(const bad of [{...cap,sms_receipt_lookup:true},{...c,sms_receipt_lookup:false},{...c,authorized:false}])assert.throws(()=>validateTestCapability({capability:bad}))
  let result={state:'provider_reported_delivered'}
  globalThis.fetch=async(url,o)=>{calls.push([url,o.method,o.credentials,o.redirect,JSON.parse(o.body)]);return {ok:true,json:async()=>result}}
  const {sms_receipt_lookup,...disabled}=c
  await assert.rejects(notificationTestsApi.smsReceipt(disabled,7,r))
  await assert.rejects(notificationTestsApi.smsReceipt(c,8,r))
  await assert.rejects(notificationTestsApi.smsReceipt(c,7,{...r,channel_revision:3}))
  assert.equal(calls.length,0)
  assert.equal(await notificationTestsApi.smsReceipt(c,7,r),'provider_reported_delivered')
  assert.deepEqual(calls,[[`/api/notification-tests/${r.id}/receipt`,'POST','same-origin','error',{ack:'lookup-sms-receipt-v1'}]])
  result={state:'provider_reported_delivered',receipt:'dummy_provider_payload'}
  await assert.rejects(notificationTestsApi.smsReceipt(c,7,r))
  result={state:'provider_processing'}
  assert.equal(await notificationTestsApi.smsReceipt(c,7,r),'provider_processing')
  result={state:'expired'}
  assert.equal(await notificationTestsApi.smsReceipt(c,7,r),'expired')
 }finally{globalThis.fetch=original}
})


test('manual preview and execution reject unexpected followed responses without interpreting their content',async()=>{
 const original=globalThis.fetch,calls=[]
 try{
  globalThis.fetch=async(path,options)=>{
   calls.push([path,options.redirect,options.method])
   return {ok:true,redirected:true,json(){assert.fail('unbound response was parsed')}}
  }
  await assert.rejects(notificationTestsApi.preview(cap,7))
  await assert.rejects(notificationTestsApi.execute(preview))
  assert.deepEqual(calls,[
   ['/api/notification-tests/preview','error','POST'],
   ['/api/notification-tests/'+record.id+'/execute','error','POST'],
  ])
 }finally{globalThis.fetch=original}
})

test('manual preview and execution never follow 307/308 on real local Fetch',async()=>{
 const original=globalThis.fetch,calls=[]
 let code=307,unexpected=0
 const first = new Set(['/api/notification-tests/preview','/api/notification-tests/'+record.id+'/execute'])
 const server=createServer((req,res)=>{
  req.resume() // Only synthetic input; never retain any body.
  if(req.method!=='POST'||!first.has(req.url)){
   unexpected++
   res.writeHead(404).end()
   return
  }
  calls.push([req.url,code])
  res.writeHead(code,{Location:'/inert-fixture-path'}).end()
 })
 server.setTimeout(3000)
 await new Promise((resolve,reject)=>{
  server.once('error',reject)
  server.listen(0,'127.0.0.1',resolve)
 })
 try{
  const origin='http://127.0.0.1:'+server.address().port
  globalThis.fetch=(path,options)=>original(new URL(path,origin), options)
  for(code of [307,308]){
   await assert.rejects(notificationTestsApi.preview(cap,7))
   await assert.rejects(notificationTestsApi.execute(preview))
  }
  assert.deepEqual(calls,[
   ['/api/notification-tests/preview',307],['/api/notification-tests/'+record.id+'/execute',307],
   ['/api/notification-tests/preview',308],['/api/notification-tests/'+record.id+'/execute',308],
  ])
  assert.equal(unexpected,0)
 }finally{
  globalThis.fetch=original
  await new Promise(resolve=>{server.close(resolve);server.closeAllConnections()})
 }
})
