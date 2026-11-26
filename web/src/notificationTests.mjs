export const FIXED_TEST_TEXT='OpsHub 通知通道测试（手动确认）。这是一条测试消息，不包含服务器或业务数据。'
export const FIXED_TEST_SUBJECT='OpsHub 通知通道测试'
const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v)
const int=(v,min=0)=>Number.isSafeInteger(v)&&v>=min
const hex=(v,n)=>typeof v==='string'&&new RegExp(`^[a-f0-9]{${n}}$`).test(v)
const fail=()=>{throw Error('通知测试响应无法核验')}
const fields=(v,names)=>object(v)&&Object.keys(v).every(k=>names.includes(k))&&names.every(k=>Object.hasOwn(v,k))
const safe=(v,max)=>typeof v==='string'&&v.isWellFormed()&&new TextEncoder().encode(v).length<=max&&!/[\x00-\x1f\x7f-\x9f]/.test(v)
const target=v=>safe(v,120)&&v===v.trim()
const testProvider=v=>v==='wecom'||v==='feishu'||v==='dingtalk'||v==='telegram'||v==='smtp'||v==='aliyun_sms'||v==='tencent_sms'
const smsProvider=v=>v==='aliyun_sms'||v==='tencent_sms'
const recipientHint=v=>typeof v==='string'&&/^[A-Za-z0-9*]\*{3}@[a-z0-9*]\*{3}$/.test(v)
const smsFields=['sms_recipient_hint','sms_sign_name','sms_template_code','sms_params_json','sms_sdk_app_id','sms_region']
function validSMS(v){
 if(typeof v.sms_recipient_hint!=='string'||!/^1[3-9][0-9]\*{4}[0-9]{4}$/.test(v.sms_recipient_hint)||!safe(v.sms_sign_name,64)||!v.sms_sign_name||v.sms_sign_name.includes('\uFFFD')||v.sms_sign_name!==v.sms_sign_name.trim()||typeof v.sms_template_code!=='string'||!safe(v.sms_params_json,1024))return false
 if(v.provider==='tencent_sms'){
  if(!/^[0-9]{1,32}$/.test(v.sms_template_code)||typeof v.sms_sdk_app_id!=='string'||!/^[0-9]{1,32}$/.test(v.sms_sdk_app_id)||typeof v.sms_region!=='string'||!['ap-guangzhou','ap-beijing','ap-nanjing'].includes(v.sms_region))return false
  try{const p=JSON.parse(v.sms_params_json);return Array.isArray(p)&&p.length<=10&&p.every(x=>['OpsHub','test','测试'].includes(x))&&JSON.stringify(p)===v.sms_params_json}catch{return false}
 }
 if(!/^SMS_[A-Za-z0-9]{1,64}$/.test(v.sms_template_code)||v.sms_sdk_app_id!==''||v.sms_region!=='')return false
 try{const p=JSON.parse(v.sms_params_json);if(!object(p)||Object.keys(p).length>10)return false;const keys=Object.keys(p).sort();if(keys.some(k=>!/^[A-Za-z][A-Za-z0-9_]{0,31}$/.test(k)||!['OpsHub','test','测试'].includes(p[k])))return false;return JSON.stringify(Object.fromEntries(keys.map(k=>[k,p[k]])))===v.sms_params_json}catch{return false}
}
const reasons={prepared:['awaiting_confirmation'],sending:['dispatch_started'],accepted:['provider_accepted'],rejected:['provider_rejected'],unknown:['outcome_unknown','process_interrupted'],not_attempted:['preflight_rejected','process_interrupted']}
export function validateTestCapability(raw){
 const c=raw?.capability
 if(!object(c))fail()
 const {sms_receipt_lookup: receipt, ...base}=c
 if(Object.hasOwn(c,'sms_receipt_lookup')&&(receipt!==true||!c.enabled||!c.authorized||!smsProvider(c.provider)))fail()
 if(!fields(base,['enabled','authorized','available','halted','provider','channel_id','channel_revision','target_label','target_hint','fixed_text','fixed_subject','smtp_recipient_hint',...smsFields])||['enabled','authorized','available','halted'].some(k=>typeof c[k]!=='boolean')||!testProvider(c.provider)||c.fixed_text!==(smsProvider(c.provider)?'':FIXED_TEST_TEXT)||c.fixed_subject!==(c.provider==='smtp'?FIXED_TEST_SUBJECT:'')||!target(c.target_label)||!target(c.target_hint))fail()
 if(smsProvider(c.provider)&&c.available?!validSMS(c):smsFields.some(k=>c[k]!==''))fail()
 if(c.provider==='smtp'&&c.available?!recipientHint(c.smtp_recipient_hint):c.smtp_recipient_hint!=='')fail()
 if(!c.authorized){if(c.channel_id!==''||c.channel_revision!==0||c.target_label!==''||c.target_hint!==''||c.available)fail()}
 else if(!hex(c.channel_id,16)||!int(c.channel_revision,1)||!c.target_label||!c.target_hint)fail()
 if(c.available&&(!c.enabled||!c.authorized||c.halted))fail()
 return structuredClone(c)
}
export function validateTestRecord(r){
 if(!fields(r,['id','sequence','actor_id','provider','channel_id','channel_revision','target_label','target_hint','smtp_recipient_hint',...smsFields,'status','reason','created_at','expires_at','started_at','finished_at'])||!testProvider(r.provider)||!hex(r.id,32)||!int(r.sequence,1)||!int(r.actor_id,1)||!hex(r.channel_id,16)||!int(r.channel_revision,1)||!target(r.target_label)||!r.target_label||!target(r.target_hint)||!r.target_hint||!['prepared','sending','accepted','rejected','unknown','not_attempted'].includes(r.status)||!reasons[r.status].includes(r.reason)||!int(r.created_at,1)||!int(r.expires_at,r.created_at)||r.expires_at!==r.created_at+300||!int(r.started_at)||!int(r.finished_at)||r.started_at!==0&&r.started_at<r.created_at)fail()
 if(smsProvider(r.provider)?!validSMS(r):smsFields.some(k=>r[k]!==''))fail()
 if(r.provider==='smtp'?!recipientHint(r.smtp_recipient_hint):r.smtp_recipient_hint!=='')fail()
 if(r.status==='prepared'&&(r.started_at!==0||r.finished_at!==0))fail()
 if(r.status==='sending'&&(!r.started_at||r.started_at<r.created_at||r.finished_at!==0))fail()
 if(!['prepared','sending'].includes(r.status)&&(!r.finished_at||r.finished_at<r.created_at||r.started_at>r.finished_at||r.status!=='not_attempted'&&!r.started_at))fail()
 return structuredClone(r)
}
// GET may add bounded evidence; POST receipts keep the original strict shape.
export function validateTestReadRecord(raw){
 if(!object(raw))fail()
 if(!Object.hasOwn(raw,'attempt_evidence'))return validateTestRecord(raw)
 const {attempt_evidence:e,...rest}=raw,record=validateTestRecord(rest)
 if(!fields(e,['dispatch','provider_outcome','delivery'])||
   !['not_recorded','local_claim_recorded'].includes(e.dispatch)||
   !['not_recorded','accepted','rejected','unknown'].includes(e.provider_outcome)||
   e.delivery!=='not_recorded')fail()
 if(e.dispatch==='local_claim_recorded'&&record.started_at===0)fail()
 if(e.provider_outcome!=='not_recorded'&&(e.dispatch!=='local_claim_recorded'||record.finished_at===0||e.provider_outcome!==record.status))fail()
 return {...record,attempt_evidence:structuredClone(e)}
}
const identity=['id','sequence','actor_id','provider','channel_id','channel_revision','target_label','target_hint','smtp_recipient_hint',...smsFields,'created_at','expires_at']
export function sameTestIdentity(a,b){return identity.every(k=>a[k]===b[k])}
export function canReadSMSReceipt(c, actor, r){return !!(c?.sms_receipt_lookup&&c.authorized&&c.enabled&&actor===r.actor_id&&smsProvider(r.provider)&&r.provider===c.provider&&r.channel_id===c.channel_id&&r.channel_revision===c.channel_revision&&r.status==='accepted'&&r.reason==='provider_accepted')}
const receiptStates=['unsupported','expired','limited','unconfirmed','provider_processing','provider_reported_delivered','provider_reported_failed']
async function request(path,signal,method='GET',body){
 const controller=new AbortController();let rejectCancel
 const canceled=new Promise((_,reject)=>{rejectCancel=reject})
 const cancel=()=>{controller.abort();rejectCancel(Error('通知测试请求未确认，请只读核查记录，不要重复派发'))}
 signal?.addEventListener('abort',cancel,{once:true});const timer=setTimeout(cancel,25000);if(signal?.aborted)cancel()
 try{return await Promise.race([(async()=>{if(controller.signal.aborted)fail();const r=await fetch('/api/'+path,{method,credentials:'same-origin',cache:'no-store',redirect:'error',signal:controller.signal,headers:body?{'Content-Type':'application/json'}:undefined,body:body?JSON.stringify(body):undefined});if(!r.ok||r.redirected)fail();const raw=await r.json();if(controller.signal.aborted)fail();return raw})(),canceled])}finally{clearTimeout(timer);signal?.removeEventListener('abort',cancel)}
}
export const notificationTestsApi={
 async capability(signal){return validateTestCapability(await request('notification-tests/capability',signal))},
 async actor(signal){const u=await request('auth/me',signal);if(!int(u?.id,1)||typeof u.username!=='string')fail();return u.id},
 async list(before,signal){if(before!==undefined&&!int(before,1))fail();const raw=await request('notification-tests'+(before===undefined?'':'?before='+before),signal);if(!object(raw)||!Array.isArray(raw.records)||raw.records.length>50)fail();const records=raw.records.map(validateTestReadRecord);let prev=before??Infinity;const seen=new Set();for(const r of records){if(r.sequence>=prev||seen.has(r.id))fail();prev=r.sequence;seen.add(r.id)}const next=raw.next_before??null;if(next!==null&&(!int(next,1)||records.length!==50||next!==records.at(-1).sequence))fail();return {records,next_before:next}},
 async get(old,signal){const previous=validateTestReadRecord(old);const raw=await request('notification-tests/'+previous.id,signal);if(!fields(raw,['record']))fail();const r=validateTestReadRecord(raw.record);if(!sameTestIdentity(previous,r))fail();return r},
 async smsReceipt(c,actor,old,signal){validateTestCapability({capability:c});const previous=validateTestReadRecord(old);if(!canReadSMSReceipt(c,actor,previous))fail();const raw=await request('notification-tests/'+previous.id+'/receipt',signal,'POST',{ack:'lookup-sms-receipt-v1'});if(!fields(raw,['state'])||!receiptStates.includes(raw.state))fail();return raw.state},
 async preview(c,actor,signal){validateTestCapability({capability:c});if(!c.available||!int(actor,1))fail();const raw=await request('notification-tests/preview',signal,'POST',{channel_id:c.channel_id,expected_revision:c.channel_revision,ack:`preview-${c.provider}-test-v1`}),record=validateTestRecord(raw.record);if(!hex(raw.confirmation_token,64)||!int(raw.expires_at,1)||raw.expires_at!==record.expires_at||raw.expires_at<=Date.now()/1000||raw.expires_at>Date.now()/1000+330||record.status!=='prepared'||record.actor_id!==actor||record.provider!==c.provider||record.channel_id!==c.channel_id||record.channel_revision!==c.channel_revision||record.target_label!==c.target_label||record.target_hint!==c.target_hint||record.smtp_recipient_hint!==c.smtp_recipient_hint||smsFields.some(k=>record[k]!==c[k]))fail();return {record,confirmation_token:raw.confirmation_token,expires_at:raw.expires_at}},
 async execute(preview,signal){if(!hex(preview.confirmation_token,64)||preview.expires_at<=Date.now()/1000)fail();validateTestRecord(preview.record);const raw=await request('notification-tests/'+preview.record.id+'/execute',signal,'POST',{confirmation_token:preview.confirmation_token,ack:`send-${preview.record.provider}-test-v1`}),record=validateTestRecord(raw.record);if(!sameTestIdentity(preview.record,record))fail();return record},
}
