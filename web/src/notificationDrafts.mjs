import {canonicalSSHHost} from './sshConnections.mjs'

const object = v => v !== null && typeof v === 'object' && !Array.isArray(v)
const int = (v,min=0) => Number.isSafeInteger(v) && v>=min
const bytes = s => new TextEncoder().encode(s).length
const fail = () => { throw Error('通知草稿或响应无法核验') }
export const providerIds = ['smtp','aliyun_sms','tencent_sms','wecom','feishu','dingtalk','telegram']
const category = id => id==='smtp'?'email':id.endsWith('_sms')?'sms':id
export function validateProviders(raw){
 if(!object(raw)||!Array.isArray(raw.providers)||raw.providers.length!==7)fail()
 const seen=new Set()
 for(const p of raw.providers){if(!object(p)||Object.keys(p).some(k=>!['id','category','status','implemented','can_enable','schema_version','adapter_implemented'].includes(k))||!providerIds.includes(p.id)||seen.has(p.id)||p.category!==category(p.id)||p.status!=='planned'||p.implemented!==false||p.can_enable!==false||p.adapter_implemented!==true||p.schema_version!==1)fail();seen.add(p.id)}
 return structuredClone(raw.providers)
}
function nameValue(name){if(typeof name!=='string'||!name.isWellFormed()||!name.trim()||bytes(name.trim())>64||/[\x00-\x1f\x7f-\x9f]/.test(name))fail();return name.trim()}
export const validateNotificationName=nameValue
function assertNotificationChannel(c){
 const keys=['id','name','provider','schema_version','revision','enabled','configured','created_at','updated_at','last_test_at','last_test_status','last_test_error']
 if(!object(c)||Object.keys(c).some(k=>!keys.includes(k))||typeof c.id!=='string'||!/^[a-f0-9]{16}$/.test(c.id)||nameValue(c.name)!==c.name||!providerIds.includes(c.provider)||c.schema_version!==1||!int(c.revision,1)||c.enabled!==false||c.configured!==true||!int(c.created_at,1)||!int(c.updated_at,c.created_at))fail()
 if(c.last_test_at!==undefined&&!int(c.last_test_at,0))fail()
 if(c.last_test_status!==undefined&&!['','ok','failed'].includes(c.last_test_status))fail()
 if(c.last_test_error!==undefined&&typeof c.last_test_error!=='string')fail()
}
export function validateChannel(c){assertNotificationChannel(c);return structuredClone(c)}
export function notificationDraftNextRevision(channel){
 try{assertNotificationChannel(channel)}catch{return null}
 return channel.revision<Number.MAX_SAFE_INTEGER?channel.revision+1:null
}
const bounded=(s,min,max)=>typeof s==='string'&&s.isWellFormed()&&bytes(s)>=min&&bytes(s)<=max&&!/[\x00-\x1f\x7f-\x9f]/.test(s)
const match=(s,re)=>typeof s==='string'&&re.test(s)
const key=s=>match(s,/^[\x21-\x7e]{1,256}$/)
const token=s=>match(s,/^[A-Za-z0-9_-]{1,256}$/)
const phone=s=>match(s,/^1[3-9][0-9]{9}$/)
// Deliberately simple bare-address UI subset; never accepts display names/URLs.
const email=s=>bounded(s,1,320)&&/^[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~]+(?:\.[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~]+)*@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$/.test(s)&&!s.split('@')[1].includes('..')
const list=(v,check)=>Array.isArray(v)&&v.length>=1&&v.length<=10&&new Set(v).size===v.length&&v.every(check)
const configFields={smtp:['host','port','tls_mode','username','password','from','to'],aliyun_sms:['access_key_id','access_key_secret','sign_name','template_code','phone_numbers','template_params'],tencent_sms:['secret_id','secret_key','sdk_app_id','sign_name','template_id','region','phone_numbers','template_params'],wecom:['webhook_key'],feishu:['webhook_token','signing_secret'],dingtalk:['access_token','signing_secret'],telegram:['bot_token','chat_id']}
function assertNotificationConfig(provider,c){
 const fields=configFields[provider]
 if(!providerIds.includes(provider)||!object(c)||Object.keys(c).length!==fields.length||fields.some(k=>!Object.hasOwn(c,k)))fail()
 let valid=false
 switch(provider){
 case 'smtp':{
  let host=false;try{canonicalSSHHost(c.host);host=true}catch{}
  valid=host&&int(c.port,1)&&c.port<=65535&&['implicit','starttls'].includes(c.tls_mode)&&bounded(c.username,1,256)&&bounded(c.password,1,1024)&&email(c.from)&&list(c.to,email);break
 }
 case 'aliyun_sms':valid=key(c.access_key_id)&&key(c.access_key_secret)&&bounded(c.sign_name,1,64)&&match(c.template_code,/^SMS_[A-Za-z0-9]{1,64}$/)&&list(c.phone_numbers,phone)&&object(c.template_params)&&Object.keys(c.template_params).length<=10&&Object.entries(c.template_params).every(([k,v])=>/^[A-Za-z][A-Za-z0-9_]{0,31}$/.test(k)&&bounded(v,0,256));break
 case 'tencent_sms':valid=key(c.secret_id)&&key(c.secret_key)&&bounded(c.sign_name,1,64)&&match(c.sdk_app_id,/^[0-9]{1,32}$/)&&match(c.template_id,/^[0-9]{1,32}$/)&&['ap-guangzhou','ap-beijing','ap-nanjing'].includes(c.region)&&list(c.phone_numbers,phone)&&Array.isArray(c.template_params)&&c.template_params.length<=10&&c.template_params.every(v=>bounded(v,0,256));break
 case 'wecom':valid=token(c.webhook_key);break
 case 'feishu':valid=token(c.webhook_token)&&key(c.signing_secret);break
 case 'dingtalk':valid=token(c.access_token)&&key(c.signing_secret);break
 case 'telegram':valid=match(c.bot_token,/^[0-9]{1,20}:[A-Za-z0-9_-]{1,128}$/)&&match(c.chat_id,/^-?[1-9][0-9]{0,19}$/);break
 }
 if(!valid||!withinDraftJSONLimit(c))fail()
}
// The controller bounds its encoding/json output as well as the incoming
// field. Count the canonical expansion without building a second secret JSON.
function withinDraftJSONLimit(c){
 const limit=16384
 const raw=JSON.stringify(c)
 let size=bytes(raw)
 if(size>limit)return false
 for(const ch of raw){
  if(ch==='<'||ch==='>'||ch==='&')size+=5
  else if(ch==='\u2028'||ch==='\u2029')size+=3
  if(size>limit)return false
 }
 return true
}
export function validateNotificationConfig(provider,c){assertNotificationConfig(provider,c);return structuredClone(c)}
// These are constructor syntax checks only. They do not read deployment
// policy or decide whether an endpoint, credential or recipient will work.
const smtpDNS = s => !/^[0-9.]+$/.test(s) &&
 s.split('.').every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
const smsKeyID = s => /^[A-Za-z0-9]{1,128}$/.test(s)
const telegramChatMax = '4503599627370495'

export function checkNotificationDraftReadiness(provider,c){
 const correction = reason => ({state:'needs_correction',reason})
 try{
  assertNotificationConfig(provider,c)
  if(provider==='smtp'){
   if(c.port!==465||c.tls_mode!=='implicit')return correction('smtp_transport')
   if(!smtpDNS(c.host))return correction('smtp_host')
   // The existing bare-address grammar guarantees ASCII.
   if(c.from.length>254||c.to.some(s=>s.length>254))return correction('smtp_mailboxes')
   // Count the wire length without assembling or base64-encoding credentials.
   const plainBytes=2+bytes(c.username)+bytes(c.password)
   if('AUTH PLAIN '.length+4*Math.ceil(plainBytes/3)+2>512)return correction('smtp_auth_size')
  }
  if((provider==='aliyun_sms'&&!smsKeyID(c.access_key_id))||
     (provider==='tencent_sms'&&!smsKeyID(c.secret_id)))return correction('sms_key_id')
  if(provider==='telegram'){
   const magnitude=c.chat_id.startsWith('-')?c.chat_id.slice(1):c.chat_id
   if(magnitude.length>telegramChatMax.length||
      (magnitude.length===telegramChatMax.length&&magnitude>telegramChatMax))return correction('telegram_chat_range')
  }
  return {state:'local_ready',reason:'syntax_only'}
 }catch{
  return correction('draft_fields')
 }
}

// Absence is only meaningful after the caller confirms a fresh, complete
// list. Count validated metadata without copying or retaining any rows.
export function summarizeNotificationDraftReadiness(rows,confirmed){
 const unchecked = () => providerIds.map(provider=>({provider,state:'not_checked',count:null}))
 if(confirmed!==true||!Array.isArray(rows)||rows.length>100)return unchecked()
 const seen=new Set()
 const counts=new Map()
 try{
  for(const row of rows){
   assertNotificationChannel(row)
   if(seen.has(row.id))return unchecked()
   seen.add(row.id)
   counts.set(row.provider,(counts.get(row.provider)??0)+1)
  }
 }catch{
  return unchecked()
 }
 return providerIds.map(provider=>{
  const count=counts.get(provider)??0
  return {provider,state:count===0?'not_configured':'saved_disabled',count}
 })
}
class NotificationDraftConflict extends Error {}
export function isNotificationDraftConflict(err){return err instanceof NotificationDraftConflict}

async function request(path,signal,method='GET',body){
 const controller=new AbortController();let rejectCancel
 const canceled=new Promise((_,reject)=>{rejectCancel=reject})
 const cancel=()=>{controller.abort();rejectCancel(Error('通知草稿请求取消或超时，修改结果可能未知'))}
 signal?.addEventListener('abort',cancel,{once:true});const timer=setTimeout(cancel,30000);if(signal?.aborted)cancel()
 try {
  return await Promise.race([(async()=>{
   if(controller.signal.aborted)fail()
   const versionWrite=(method==='PUT'||method==='DELETE')&&/^notification-channels\/[a-f0-9]{16}$/.test(path)
   const response=await fetch('/api/'+path,{method,credentials:'same-origin',cache:'no-store',redirect:'error',signal:controller.signal,
    headers:body?{'Content-Type':'application/json'}:undefined,body:body?JSON.stringify(body):undefined})
   if(response.redirected)throw Error('通知草稿请求未确认，请重新读取')
   if(!response.ok){
    if(versionWrite&&response.status===409&&response.redirected===false&&
      response.headers?.get('cache-control')==='no-store'&&
      response.headers?.get('content-type')==='application/json; charset=utf-8'){
     const raw=await response.json()
     if(!controller.signal.aborted&&object(raw)&&Object.keys(raw).length===5&&
      raw.draft_outcome==='not_applied_version_conflict_v1'&&raw.error==='通知草稿已变化，请重新读取'&&
      raw.channel_id===path.slice('notification-channels/'.length)&&
      raw.expected_revision===body?.expected_revision&&raw.method===method){
      throw new NotificationDraftConflict('通知草稿已变化，本次没有修改')
     }
    }
    throw Error('通知草稿请求未确认，请重新读取')
   }
   const raw=await response.json();if(controller.signal.aborted)fail();return raw
  })(),canceled])
 }finally{clearTimeout(timer);signal?.removeEventListener('abort',cancel)}
}
const idPath=id=>{if(typeof id!=='string'||!/^[a-f0-9]{16}$/.test(id))fail();return 'notification-channels/'+id}
export const notificationDraftsApi={
 async providers(signal){return validateProviders(await request('notification-providers',signal))},
 async list(signal){const raw=await request('notification-channels',signal);if(!object(raw)||!Array.isArray(raw.channels)||raw.channels.length>100)fail();const rows=raw.channels.map(validateChannel);if(new Set(rows.map(r=>r.id)).size!==rows.length)fail();return rows},
 async get(id,signal){const raw=await request(idPath(id),signal),c=validateChannel(raw.channel);if(c.id!==id)fail();return c},
 async create(input,signal){const name=nameValue(input.name),config=validateNotificationConfig(input.provider,input.config);const raw=await request('notification-channels',signal,'POST',{name,provider:input.provider,schema_version:1,config,ack:'save-notification-draft-v1'}),c=validateChannel(raw.channel);if(raw.ok!==true||c.revision!==1||c.name!==name||c.provider!==input.provider)fail();return c},
 async update(old,input,signal){const next=notificationDraftNextRevision(old);if(next===null)fail();const name=nameValue(input.name);if(!['keep','replace'].includes(input.config_action)||input.config_action==='keep'&&input.config!==undefined)fail();const config=input.config_action==='replace'?validateNotificationConfig(old.provider,input.config):undefined;const raw=await request(idPath(old.id),signal,'PUT',{name,expected_revision:old.revision,config_action:input.config_action,...(config?{config}:{}),ack:'update-notification-draft-v1'}),c=validateChannel(raw.channel);if(raw.ok!==true||c.id!==old.id||c.revision!==next||c.name!==name||c.provider!==old.provider||c.created_at!==old.created_at)fail();return c},
 async remove(old,signal){validateChannel(old);const raw=await request(idPath(old.id),signal,'DELETE',{expected_revision:old.revision,ack:'delete-notification-draft-v1'});if(!object(raw)||raw.ok!==true)fail()},
}
