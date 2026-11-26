import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {publicKeyBlob,fingerprintEd25519,validateSSHInput,validateConnection,canKeepCredential,sshConnectionsApi,canonicalSSHHost,requiresSSHHostConfirmation} from '../src/sshConnections.mjs'
const blob=new Uint8Array(51),view=new DataView(blob.buffer)
view.setUint32(0,11);blob.set(new TextEncoder().encode('ssh-ed25519'),4);view.setUint32(15,32);blob.fill(7,19)
const key='ssh-ed25519 '+btoa(String.fromCharCode(...blob))
const input={name:'synthetic',host:'example.invalid',port:22,username:'fixture',auth_type:'password',host_public_key:key,credential:'synthetic-only'}
const connection={...input,credential:undefined,server_id:'a'.repeat(16),mode:'ssh',revision:1,host_key_fingerprint:await fingerprintEd25519(key),credential_configured:true,created_at:1,updated_at:1};delete connection.credential
test('exact public Ed25519 blob and deterministic fingerprint, no TOFU',async()=>{
 assert.equal(publicKeyBlob(key).length,51);assert.match(await fingerprintEd25519(key),/^SHA256:[A-Za-z0-9+/]{43}$/)
 for(const bad of [key+' comment',key+'\n'+key,key.replace('ssh-ed25519','ssh-rsa'),key.replace(' ','  '),'ssh-ed25519 AAAA'])assert.throws(()=>publicKeyBlob(bad))
})
test('bounded connection inputs and explicit credential requirements',()=>{
 assert.equal(validateSSHInput({...input,name:' synthetic '},true).name,'synthetic')
 for(const patch of [{host:'https://example.invalid'},{host:'host/path'},{host:'fe80::1%en0'},{host:'[::1]'},{port:0},{username:'user;echo'},{name:'中'.repeat(22)},{credential:'x'.repeat(1025)},{credential:'a\0b'}])assert.throws(()=>validateSSHInput({...input,...patch},true))
 assert.equal(validateSSHInput({...input,host:'::1'},true).host,'::1')
})
test('keep credentials only for unchanged connection identity',()=>{
 assert.equal(canKeepCredential(connection,{...input,name:'rename'}),true)
 for(const patch of [{host:'other.invalid'},{port:2222},{username:'other'},{auth_type:'private_key'}])assert.equal(canKeepCredential(connection,{...input,...patch}),false)
})
test('metadata never accepts credential fields, missing revision or false configured',()=>{
 assert.equal(validateConnection(connection).revision,1)
 for(const patch of [{credential:'leak'},{private_key:'leak'},{revision:0},{mode:'agent'},{credential_configured:false},{host_key_fingerprint:'wrong'}])assert.throws(()=>validateConnection({...connection,...patch}))
})
test('mock requests never connect SSH, exact keep payload omits credentials and pin change needs confirmation',async()=>{
 const original=globalThis.fetch,calls=[]
 globalThis.fetch=async(url,options)=>{calls.push({url,options});return {ok:true,json:async()=>({ok:true,connection:{...connection,name:'rename',revision:2}})}}
 try{
  await sshConnectionsApi.update(connection,{...input,name:'rename'},'keep',undefined)
  const body=JSON.parse(calls[0].options.body);assert.equal(body.credential,undefined);assert.equal(body.expected_revision,1);assert.equal(body.ack,'update-ssh-connection-v1')
  const other=blob.slice();other[50]=8;const changed='ssh-ed25519 '+btoa(String.fromCharCode(...other))
  await assert.rejects(sshConnectionsApi.update(connection,{...input,host_public_key:changed},'keep',undefined));assert.equal(calls.length,1)
 }finally{globalThis.fetch=original}
})
test('bad save receipt and duplicate list cannot become success',async()=>{
 const original=globalThis.fetch
 try{
  globalThis.fetch=async()=>({ok:true,json:async()=>({ok:true,connection:{...connection,host:'other.invalid'}})})
  await assert.rejects(sshConnectionsApi.create(input))
  globalThis.fetch=async()=>({ok:true,json:async()=>({servers:[connection,connection]})})
  await assert.rejects(sshConnectionsApi.list())
 }finally{globalThis.fetch=original}
})
test('host canonicalization matches DNS and netip IPv6 without weakening receipts',async()=>{
 const cases=[['EXAMPLE.invalid','example.invalid'],['2001:0DB8:0:0:0:0:0:1','2001:db8::1'],['0:0:0:0:0:ffff:c000:201','::ffff:192.0.2.1'],['::ffff:192.0.2.1','::ffff:192.0.2.1'],['::ffff:0:0','::ffff:0.0.0.0'],['2001:db8:0:1:1:1:1:1','2001:db8:0:1:1:1:1:1']]
 const original=globalThis.fetch
 try{
  for(const [raw,canonical] of cases){
   assert.equal(canonicalSSHHost(raw),canonical)
   globalThis.fetch=async(url,options)=>{
    assert.equal(JSON.parse(options.body).host,canonical)
    return {ok:true,json:async()=>({ok:true,connection:{...connection,host:canonical}})}
   }
   assert.equal((await sshConnectionsApi.create({...input,host:raw})).host,canonical)
   if(raw!==canonical)assert.throws(()=>validateConnection({...connection,host:raw}))
  }
  globalThis.fetch=async()=>({ok:true,json:async()=>({ok:true,connection:{...connection,host:'::ffff:192.0.2.2'}})})
  await assert.rejects(sshConnectionsApi.create({...input,host:'::ffff:c000:201'}))
 }finally{globalThis.fetch=original}
 for(const bad of ['example.invalid.','::ffff:192.000.2.1','::ffff:192.0.2.256','::ffff:192.0.2.1%en0','[::1]','2001:db8:::1'])assert.throws(()=>canonicalSSHHost(bad))
})

test('canonical host confirmation predicate covers endpoint and key, not names or login-only changes',()=>{
 const alt=blob.slice();alt[50]=9;const changed='ssh-ed25519 '+btoa(String.fromCharCode(...alt))
 for(const patch of [{host:'other.invalid'},{port:2222},{host_public_key:changed}]){
  assert.equal(requiresSSHHostConfirmation(connection,{...input,...patch}),true)
 }
 for(const patch of [{name:'rename'},{username:'other'},{auth_type:'private_key'},{host:'EXAMPLE.INVALID'},{host_public_key:' '+key+' '}]){
  assert.equal(requiresSSHHostConfirmation(connection,{...input,...patch}),false)
 }
 assert.equal(requiresSSHHostConfirmation({...connection,host:'2001:db8::1'},{...input,host:'2001:0DB8:0000:0:0:0:0:1'}),false)
 assert.equal(canKeepCredential(connection,{...input,host:'EXAMPLE.INVALID'}),true)
 assert.equal(canKeepCredential({...connection,host:'2001:db8::1'},{...input,host:'2001:0DB8:0000:0:0:0:0:1'}),true)
 for(const patch of [{port:0},{host:'https://other.invalid'},{host_public_key:'invalid'}]){
  assert.throws(()=>requiresSSHHostConfirmation(connection,{...input,...patch}))
 }
})

test('host or port change with same key and key-only change require exact resulting proof before PUT',async()=>{
 const original=globalThis.fetch,calls=[]
 const alt=blob.slice();alt[50]=9;const changed='ssh-ed25519 '+btoa(String.fromCharCode(...alt))
 const alteredFP=await fingerprintEd25519(changed)
 globalThis.fetch=async(url,options)=>{
  const body=JSON.parse(options.body);calls.push({url,options,body})
  const {credential,expected_revision,credential_action,host_key_confirmation,ack,...next}=body
  return {ok:true,json:async()=>({ok:true,connection:{...connection,...next,revision:2,
    host_key_fingerprint:await fingerprintEd25519(next.host_public_key)}})}
 }
 try{
  for(const [patch,action,expected] of [[{host:'OTHER.INVALID'},'replace',connection.host_key_fingerprint],
                                      [{port:2222},'replace',connection.host_key_fingerprint],
                                      [{host_public_key:changed},'keep',alteredFP]]){
   const n=calls.length
   for(const wrong of [undefined,'',' '+expected,expected+'\n',expected===alteredFP?connection.host_key_fingerprint:alteredFP]){
    await assert.rejects(sshConnectionsApi.update(connection,{...input,...patch},action,wrong))
    assert.equal(calls.length,n,'a missing or inexact confirmation must not dispatch a PUT')
   }
   const updated=await sshConnectionsApi.update(connection,{...input,...patch},action,expected)
   assert.equal(calls.length,n+1)
   const {url,options,body}=calls[n]
   assert.equal(url,'/api/ssh-servers/'+connection.server_id)
   assert.deepEqual([options.method,options.credentials,body.ack,body.expected_revision,body.credential_action],['PUT','same-origin','update-ssh-connection-v1',1,action])
   assert.equal(body.host_key_confirmation,expected)
   assert.equal(body.credential,action==='replace'?input.credential:undefined)
   assert.equal(updated.host_key_fingerprint,expected)
   if(patch.host)assert.equal(body.host,'other.invalid')
  }
 }finally{globalThis.fetch=original}
})

test('metadata and login-only changes and canonical host no-ops never transmit a confirmation',async()=>{
 const original=globalThis.fetch,calls=[]
 globalThis.fetch=async(url,options)=>{
  const body=JSON.parse(options.body);calls.push({url,options,body})
  const {credential,expected_revision,credential_action,ack,...next}=body
  return {ok:true,json:async()=>({ok:true,connection:{...connection,...next,revision:2}})}
 }
 try{
  for(const [base,patch,action] of [[connection,{name:'rename'},'keep'],
                                 [connection,{username:'other'},'replace'],
                                 [connection,{host:'EXAMPLE.INVALID'},'keep'],
                                 [{...connection,host:'2001:db8::1'},{host:'2001:0DB8:0:0:0:0:0:1'},'keep']]){
   await sshConnectionsApi.update(base,{...input,...patch},action,connection.host_key_fingerprint)
   const {body,options}=calls.at(-1)
   assert.equal(options.method,'PUT')
   assert.equal(Object.hasOwn(body,'host_key_confirmation'),false)
   assert.equal(body.host,base.host)
   assert.equal(body.credential,action==='replace'?input.credential:undefined)
  }
 }finally{globalThis.fetch=original}
})

test('SSH edit binds the displayed proof to the current key and resets confirmation on edits',()=>{
 const source=readFileSync(new URL('../src/components/SSHConnectionsPanel.tsx',import.meta.url),'utf8')
 assert.match(source,/resolvedFingerprint\?\.key === fingerprintKey/)
 assert.match(source,/if \(current\) setResolvedFingerprint\(\{ key: fingerprintKey, value \}\)/)
 assert.match(source,/requiresSSHHostConfirmation\(baseline, input\)/)
 assert.match(source,/confirmHost && pinConfirmation !== fingerprint/)
 assert.match(source,/clearConfirmation = \(\) => \{ setAck\(false\); setPinConfirmation\(''\)/)
 assert.match(source,/即使公钥指纹没有变化/)
})

test('loopback preview POST is deliberate, exact and never includes key or user input',async()=>{
 const original=globalThis.fetch,calls=[]
 const row={...connection,host:'127.0.0.1',port:22022,auth_type:'private_key',loopback_check_available:true}
 const result={server_id:row.server_id,revision:row.revision,status:'authenticated_then_closed'}
 let response=result
 globalThis.fetch=async(url,options)=>{
  calls.push({url,options})
  return {ok:true,json:async()=>response}
 }
 try{
  for(const invalid of [{loopback_check_available:undefined},{loopback_check_available:false},{host:'192.168.1.10'},{host:'localhost'},{port:22},{auth_type:'password'}]){
   await assert.rejects(sshConnectionsApi.verifyLoopback({...row,...invalid}))
  }
  assert.equal(calls.length,0)
  const got=await sshConnectionsApi.verifyLoopback(row)
  assert.deepEqual([got.id,got.revision,got.status],[row.server_id,row.revision,'authenticated_then_closed'])
  const [{url,options}]=calls
  assert.equal(url,'/api/ssh-servers/'+row.server_id+'/verify-loopback')
  assert.equal(options.credentials,'same-origin')
  assert.equal(options.method,'POST')
  assert.deepEqual(JSON.parse(options.body),{expected_revision:row.revision,ack:'check-loopback-ssh-auth-v1'})
  for(const invalid of [{server_id:'bbbbbbbbbbbbbbbb'},{revision:row.revision+1},{status:'online'},{status:'toString'},{private_key:'unexpected'}]){
   response={...result,...invalid}
   await assert.rejects(sshConnectionsApi.verifyLoopback(row))
  }
  assert.equal(calls.length,6,'a bad receipt never initiates a replay')
 }finally{globalThis.fetch=original}
})
