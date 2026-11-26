const bytes = s => new TextEncoder().encode(s).length
const int = (v, min = 0) => Number.isSafeInteger(v) && v >= min
const object = v => v && typeof v === 'object' && !Array.isArray(v)
const same = (a,b) => ['name','host','port','username','auth_type','host_public_key'].every(k=>a[k]===b[k])
function fail(){throw Error('SSH 配置或响应无法核验')}
export function publicKeyBlob(value){
 if(typeof value!=='string')fail()
 const key=value.trim(), match=/^ssh-ed25519 ([A-Za-z0-9+/]+={0,2})$/.exec(key)
 if(!match)fail()
 let raw;try{raw=atob(match[1])}catch{fail()}
 if(btoa(raw)!==match[1]||raw.length!==51)fail()
 const data=Uint8Array.from(raw,c=>c.charCodeAt(0)),view=new DataView(data.buffer)
 if(view.getUint32(0)!==11||new TextDecoder().decode(data.slice(4,15))!=='ssh-ed25519'||view.getUint32(15)!==32)fail()
 return data
}
export async function fingerprintEd25519(key){const hash=await crypto.subtle.digest('SHA-256',publicKeyBlob(key));return 'SHA256:'+btoa(String.fromCharCode(...new Uint8Array(hash))).replace(/=+$/,'')}
function hostValid(host){
 if(typeof host!=='string'||host.length>253||!host||/[\s/%\[\]?#@]/.test(host))return false
 if(host.includes(':')){try{return new URL(`http://[${host}]/`).hostname.startsWith('[')}catch{return false}}
 if(/^[0-9.]+$/.test(host))return host.split('.').length===4&&host.split('.').every(p=>/^(0|[1-9][0-9]{0,2})$/.test(p)&&Number(p)<=255)
 return host.split('.').every(p=>/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(p))
}
// Match netip.String for IPv6, including its dotted IPv4-mapped form.
export function canonicalSSHHost(host){
 if(!hostValid(host))fail()
 if(!host.includes(':'))return host.toLowerCase()
 const normalized=new URL(`http://[${host}]/`).hostname.slice(1,-1)
 const mapped=/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(normalized)
 if(!mapped)return normalized
 const high=parseInt(mapped[1],16),low=parseInt(mapped[2],16)
 return `::ffff:${high>>>8}.${high&255}.${low>>>8}.${low&255}`
}
export function validateSSHInput(value,requireCredential=false){
 if(!object(value)||typeof value.name!=='string'||!value.name.trim()||bytes(value.name.trim())>64||/[\x00-\x1f\x7f]/.test(value.name)||!hostValid(value.host)||!int(value.port,1)||value.port>65535||typeof value.username!=='string'||!/^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$/.test(value.username)||!['password','private_key'].includes(value.auth_type))fail()
 publicKeyBlob(value.host_public_key)
 if(requireCredential){if(typeof value.credential!=='string'||!value.credential||value.credential.includes('\0'))fail();if(value.auth_type==='password'?bytes(value.credential)>1024:bytes(value.credential)>16384||!value.credential.trim().startsWith('-----BEGIN OPENSSH PRIVATE KEY-----')||!value.credential.trim().endsWith('-----END OPENSSH PRIVATE KEY-----'))fail()}
 return {name:value.name.trim(),host:canonicalSSHHost(value.host),port:value.port,username:value.username,auth_type:value.auth_type,host_public_key:value.host_public_key.trim(),...(requireCredential?{credential:value.credential}:{})}
}
export function validateConnection(value){
 if(!object(value)||typeof value.server_id!=='string'||!/^[a-f0-9]{16}$/.test(value.server_id)||value.mode!=='ssh'||!int(value.revision,1)||value.credential_configured!==true||!int(value.created_at,1)||!int(value.updated_at,1)||value.updated_at<value.created_at||typeof value.host_key_fingerprint!=='string'||!/^SHA256:[A-Za-z0-9+/]{43}$/.test(value.host_key_fingerprint)||'credential'in value||'password'in value||'private_key'in value)fail()
 const input=validateSSHInput(value)
 if(!same(input,value))fail()
 return structuredClone(value)
}
export function canKeepCredential(old,input){
 try{return canonicalSSHHost(old.host)===canonicalSSHHost(input.host)&&['port','username','auth_type'].every(k=>old[k]===input[k])}catch{return false}
}
// A known key alone is not consent to use it at another host or port.
export function requiresSSHHostConfirmation(old,input){
 const previous=canonicalSSHHost(old.host),next=canonicalSSHHost(input.host)
 if(!int(old.port,1)||old.port>65535||!int(input.port,1)||input.port>65535)fail()
 publicKeyBlob(old.host_public_key);publicKeyBlob(input.host_public_key)
 return previous!==next||old.port!==input.port||old.host_public_key.trim()!==input.host_public_key.trim()
}
async function verified(value){const c=validateConnection(value);if(await fingerprintEd25519(c.host_public_key)!==c.host_key_fingerprint)fail();return c}
async function request(path,signal,method='GET',body){
 const controller=new AbortController();let rejectCancel
 const canceled=new Promise((_,reject)=>{rejectCancel=reject})
 const cancel=()=>{controller.abort();rejectCancel(Error('SSH 配置请求取消或超时，写入结果可能未知'))}
 signal?.addEventListener('abort',cancel,{once:true});const timer=setTimeout(cancel,30000);if(signal?.aborted)cancel()
 try{return await Promise.race([(async()=>{if(controller.signal.aborted)fail();const response=await fetch('/api/ssh-servers'+path,{method,credentials:'same-origin',cache:'no-store',signal:controller.signal,headers:body?{'Content-Type':'application/json'}:undefined,body:body?JSON.stringify(body):undefined});if(!response.ok)throw Error('SSH 配置请求未确认，请重新读取');const raw=await response.json();if(controller.signal.aborted)fail();return raw})(),canceled])}finally{clearTimeout(timer);signal?.removeEventListener('abort',cancel)}
}
const idPath=id=>{if(typeof id!=='string'||!/^[a-f0-9]{16}$/.test(id))fail();return '/'+id}
export const loopbackSSHStatuses = Object.freeze({
 authenticated_then_closed:'已使用指定私钥完成一次 SSH 认证并断开。没有打开会话或执行命令。',
 pin_mismatch:'主机指纹不符；没有提交私钥签名。',
 authentication_or_protocol_failed:'主机指纹通过，但未确认指定私钥认证。',
 authentication_not_proven:'服务端没有证明指定私钥实际参与认证。',
 invalid_input:'保存的凭据不符合试用要求：仅支持未加密 OpenSSH Ed25519 私钥。',
 connection_failed:'此次回环连接未建立。',
 handshake_failed:'此次 SSH 握手未确认。',
 deadline_exceeded:'此次验证超时，没有成功结论。',
 canceled:'此次验证取消，没有成功结论。',
 closure_unknown:'未确认连接已关闭，没有成功结论。',
})
export const sshConnectionsApi={
 async list(signal){const raw=await request('',signal);if(!object(raw)||!Array.isArray(raw.servers))fail();const seen=new Set();return Promise.all(raw.servers.map(async v=>{const c=await verified(v);if(seen.has(c.server_id))fail();seen.add(c.server_id);return c}))},
 async get(id,signal){const raw=await request(idPath(id),signal),c=await verified(raw.connection);if(c.server_id!==id)fail();return c},
 async create(input,signal){const data=validateSSHInput(input,true),raw=await request('',signal,'POST',{...data,ack:'save-ssh-connection-v1'}),c=await verified(raw.connection);if(raw.ok!==true||c.revision!==1||!same(c,data))fail();return c},
 async update(old,input,action,confirmation,signal){validateConnection(old);if(!['keep','replace'].includes(action))fail();const data=validateSSHInput(input,action==='replace');if(action==='keep'&&!canKeepCredential(old,data))fail();const confirmHost=requiresSSHHostConfirmation(old,data);if(confirmHost&&(typeof confirmation!=='string'||!confirmation||confirmation!==await fingerprintEd25519(data.host_public_key)))fail();const raw=await request(idPath(old.server_id),signal,'PUT',{...data,expected_revision:old.revision,credential_action:action,ack:'update-ssh-connection-v1',...(confirmHost?{host_key_confirmation:confirmation}:{})}),c=await verified(raw.connection);if(raw.ok!==true||c.server_id!==old.server_id||c.revision!==old.revision+1||c.created_at!==old.created_at||!same(c,data))fail();return c},
 async verifyLoopback(old,signal){
  validateConnection(old)
  if(old.loopback_check_available!==true||old.host!=='127.0.0.1'||old.port<1024||old.auth_type!=='private_key')fail()
  const raw=await request(idPath(old.server_id)+'/verify-loopback',signal,'POST',{expected_revision:old.revision,ack:'check-loopback-ssh-auth-v1'})
  if(!object(raw)||Object.keys(raw).length!==3||raw.server_id!==old.server_id||raw.revision!==old.revision||typeof raw.status!=='string'||!Object.hasOwn(loopbackSSHStatuses,raw.status))fail()
  return {id:old.server_id,revision:old.revision,status:raw.status,message:loopbackSSHStatuses[raw.status]}
 },
 async remove(old,signal){validateConnection(old);const raw=await request(idPath(old.server_id),signal,'DELETE',{expected_revision:old.revision,ack:'delete-ssh-connection-v1'});if(!object(raw)||raw.ok!==true)fail()},
}
