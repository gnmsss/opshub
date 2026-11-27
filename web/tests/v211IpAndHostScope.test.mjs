import assert from 'node:assert/strict'
import test from 'node:test'
import { registerHooks, stripTypeScriptTypes } from 'node:module'
import { existsSync, readFileSync } from 'node:fs'
import { resolveServerDisplayIPs } from '../src/serverIp.mjs'
import { createRequestScope, effectiveServerId, hostScopeLocation, scopedWebEnvs, serverIdFromPath } from '../src/hostScope.mjs'
import { readWebEnvironment } from '../src/webDetection.mjs'
import { createHarness } from './hostScopeHarness.mjs'

registerHooks({resolve(specifier,context,next){
  if(specifier.startsWith('.') && context.parentURL){const url=new URL(specifier+'.ts',context.parentURL);if(existsSync(url))return next(url.href,context)}
  return next(specifier,context)
},load(url,context,next){
  if(url.endsWith('.ts'))return {format:'module',source:stripTypeScriptTypes(readFileSync(new URL(url),'utf8'),{mode:'transform'}),shortCircuit:true}
  return next(url,context)
}})
const {api,dbApi,dockerApi,webApi,webStreams}=await import('../src/api.ts')
const A='0000111100001111',B='0000222200002222'
const servers=[{id:A,name:'服务器1',mode:'agent',online:true,host:{ip_addrs:['172.24.40.64']}},{id:B,name:'服务器2',mode:'agent',online:true,host:{ip_addrs:['172.24.46.14']}}]
const deferred=()=>{let resolve;const promise=new Promise(r=>resolve=r);return{promise,resolve}}
const json=data=>new Response(JSON.stringify(data),{headers:{'content-type':'application/json'}})
const detection=id=>({server_id:id,env:null,control_status:'ready',detect:{docker:true,native_nginx:true,conf_d_included:true,docker_status:'verified',native_status:'verified',config_status:'include_verified',native_version:'1.24.0'}})

test('IP display rejects loopback sources and preserves VPC for an old Agent',()=>{
  for(const remote_addr of ['127.0.0.1','127.5.6.7','::1','::ffff:127.0.0.1','::','0.0.0.0','169.254.1.1','fe80::1','bad']){
    const ips=resolveServerDisplayIPs({remote_addr,host:{ip_addrs:['127.0.0.1','::1','172.24.46.14','172.24.46.14']}})
    assert.equal(ips.privateIP,'172.24.46.14');assert.equal(ips.publicIP,null);assert.deepEqual(ips.publicIPs,[])
  }
  const ips=resolveServerDisplayIPs({remote_addr:'8.8.8.8',host:{ip_addrs:['172.24.46.14','8.8.8.8','2606:4700::1111']}})
  assert.deepEqual(ips.all,['172.24.46.14'])
  assert.deepEqual(ips.privateIPs,['172.24.46.14'])
  assert.equal(resolveServerDisplayIPs({remote_addr:'10.0.0.1',host:{ip_addrs:['172.24.40.64']}}).privateIP,'172.24.40.64')
})

test('all -> A -> B -> all, deep links and back preserve only common workbench tab',()=>{
  assert.equal(hostScopeLocation('/sites','?tab=certs',A),null)
  assert.equal(hostScopeLocation(`/servers/${A}`,'?tab=docker&compose_attempt=old&path=/private',B),`/servers/${B}?tab=docker`)
  assert.equal(hostScopeLocation(`/servers/${B}`,'?tab=files','all'),'/servers')
  for(const id of [A,B,A])assert.equal(serverIdFromPath(`/servers/${id}`),id)
  assert.equal(serverIdFromPath('/servers'),null)
  assert.equal(effectiveServerId(B,A),B)
  assert.deepEqual(scopedWebEnvs([{server_id:A,env:{mode:'native'}}],servers,B),[{server_id:B,server_name:'服务器2',online:true,env:null}])
})

test('late A, old refresh and revoked confirmation leases never replace B or regain validity on A return',async()=>{
  const a=createRequestScope(), b=createRequestScope(), old=a.begin(), pending=deferred();let state='B'
  const late=pending.promise.then(v=>{if(old.current())state=v})
  a.close();assert.equal(old.signal.aborted,true)
  const first=b.begin(),current=b.begin();assert.equal(first.current(),false);assert.equal(current.current(),true)
  pending.resolve('A');await late;assert.equal(state,'B')
  a.open();a.begin();assert.equal(old.current(),false)
  b.close();assert.equal(current.current(),false)
})

test('Sites environment bar and modal props follow B even when only A has an environment record',async t=>{
  const h=createHarness();t.after(()=>h.unmount());let scope=B
  const source=await h.compile('../src/pages/Sites.tsx',{
    '../contexts/HostScopeContext':{useHostScope:()=>({scopeServerId:scope,servers})},
    'react-router':{useSearchParams:()=>[new URLSearchParams(),()=>{}]},
    '../api':{webApi:{sites:async()=>[],envs:async()=>[{server_id:A,server_name:'服务器1',online:true,env:null}]},webStreams},
    '../services/wave2Api':{wave2Api:{listDNSCredentials:async()=>[]}},
    '../components/web/NginxDiscoveryPanel':{default:()=>null, NginxDiscoveryCertificates:()=>null, useNginxDiscovery:()=>({scopeKey:scope,count:0})},
  })
  h.render(source.default,{});await h.flush()
  const tags=h.all().filter(n=>n.type===h.ui.Tag&&n.props.onClick)
  assert.equal(tags.length,1);assert.equal(tags[0].key,B)
  tags[0].props.onClick();h.render();
  const modal=h.all().find(n=>n.props.server?.id===B&&n.props.scopeServerId===B)
  assert.ok(modal)
  scope=A;h.render();assert.equal(h.all().some(n=>n.props.server?.id===B),false)
})

test('EnvSetupModal re-detect/read record/setup use B URL, no hidden A body, stale A response is aborted',async t=>{
  const original=globalThis.fetch,requests=[],slow=deferred();t.after(()=>{globalThis.fetch=original})
  globalThis.fetch=async(path,init={})=>{
    requests.push({path,method:init.method,body:init.body,signal:init.signal})
    if(path===`/api/servers/${A}/web/env`)return slow.promise
    if(path.endsWith('/web/native-setup'))return json({server_id:B,can_prepare:true,reason:'ready',latest:null})
    if(init.method==='POST')return new Response('{"type":"end"}\n')
    return json(detection(B))
  }
  const old=createHarness(), h=createHarness();t.after(()=>{old.unmount();h.unmount()})
  const deps={'../../api':{webApi,webStreams}}
  const oldModule=await old.compile('../src/components/web/EnvSetupModal.tsx',deps)
  old.render(oldModule.EnvironmentForm,{server:servers[0],onClose(){},onStart(){}})
  old.unmount();slow.resolve(json(detection(A)));await old.flush()
  let job
  const module=await h.compile('../src/components/web/EnvSetupModal.tsx',deps)
  assert.equal(module.default({server:servers[0],scopeServerId:B,onClose(){},onStart(){}}),null)
  h.render(module.EnvironmentForm,{server:servers[1],onClose(){},onStart:j=>{job=j}});await h.flush()
  const button=text=>h.all().find(n=>n.type===h.ui.Button&&n.props.children===text)
  await button('重新检测').props.onClick();h.render();await h.flush()
  await button('读取记录').props.onClick();h.render();await h.flush()
  const modal=h.all().find(n=>n.type===h.ui.Modal)
  assert.equal(modal.props.title,'网站环境：服务器2')
  await modal.props.onOk();assert.ok(job);await job.run(()=>{})
  const post=requests.find(r=>r.method==='POST')
  assert.equal(post.path,`/api/servers/${B}/web/env`)
  assert.equal(JSON.parse(post.body).mode,'docker');assert.equal(JSON.parse(post.body).server_id,undefined)
  assert.ok(requests.filter(r=>r.path===`/api/servers/${B}/web/env`&&r.method==='GET').length>=2)
  assert.ok(requests.filter(r=>r.path===`/api/servers/${B}/web/native-setup`).length>=3)
  assert.equal(requests.find(r=>r.path===`/api/servers/${A}/web/env`).signal.aborted,true)
  assert.equal(requests.some(r=>r.method==='POST'&&r.path.includes(A)),false)
})

test('Images handlers delete/prune B and discard slow A inventory; stale A confirmation cannot dispatch',async t=>{
  const original=globalThis.fetch,requests=[],slow=deferred();t.after(()=>{globalThis.fetch=original})
  globalThis.fetch=async(path,init={})=>{
    requests.push({path,method:init.method})
    if(path==='/api/servers')return json(servers)
    if(path===`/api/servers/${A}/docker/images`)return slow.promise
    if(init.method==='GET')return json([{id:'sha256:B',tags:['image-b'],size:1,in_use:0,created:1}])
    return json({reclaimed:0})
  }
  const h=createHarness();t.after(()=>h.unmount())
  const m=await h.compile('../src/components/docker/ImagesView.tsx',{'../../api':{api,dockerApi,formatBytes:n=>String(n),streams:{}}})
  h.render(m.default,{serverId:A});await h.flush()
  h.render(m.default,{serverId:B});await h.flush()
  slow.resolve(json([{id:'sha256:A',tags:['image-a'],size:1}]));await h.flush()
  const table=h.all().find(n=>n.type===h.ui.Table);assert.equal(table.props.dataSource[0].id,'sha256:B')
  const cell=table.props.columns.find(c=>c.key==='actions').render(null,table.props.dataSource[0])
  h.all(cell).find(n=>n.type===h.ui.Button&&n.props.danger).props.onClick()
  await h.confirmations.at(-1).onOk()
  h.all().find(n=>n.type===h.ui.Button&&n.props.children==='清理悬空镜像').props.onClick()
  await h.confirmations.at(-1).onOk()
  const stale=h.confirmations.at(-1);h.render(m.default,{serverId:A});const count=requests.length;await stale.onOk()
  assert.equal(requests.length,count);assert.equal(stale.destroyed,true)
  assert.ok(requests.some(r=>r.method==='DELETE'&&r.path.includes(`/servers/${B}/`)))
  assert.ok(requests.some(r=>r.method==='POST'&&r.path===`/api/servers/${B}/docker/images/prune`))
})

test('database manual/adopt handlers dispatch B after A -> B',async t=>{
  const original=globalThis.fetch,requests=[];t.after(()=>{globalThis.fetch=original})
  globalThis.fetch=async(path,init={})=>{
    requests.push({path,method:init.method,body:init.body&&JSON.parse(init.body)})
    if(path==='/api/servers')return json(servers)
    if(path.startsWith('/api/db/discover'))return json([{container:'db-b',type:'mysql',has_password:true,state:'running',username:'root'}])
    return json({})
  }
  const h=createHarness();t.after(()=>h.unmount())
  const db=await h.compile('../src/components/db/AddInstanceModal.tsx',{'../../api':{api,dbApi}})
  h.render(db.default,{open:true,scopeServerId:A,onClose(){}});await h.flush()
  h.render(db.default,{open:true,scopeServerId:B,onClose(){}});await h.flush()
  await h.all().find(n=>n.type===h.ui.Button&&n.props.children==='测试连接并添加').props.onClick()
  assert.equal(requests.find(r=>r.path==='/api/db/instances').body.server_id,B)
  const table=h.all().find(n=>n.type===h.ui.Table)
  const adopt=table.props.columns.find(c=>c.key==='a').render(null,table.props.dataSource[0])
  await adopt.props.onClick()
  assert.equal(requests.filter(r=>r.path==='/api/db/instances').length,2)
  assert.ok(requests.filter(r=>r.path==='/api/db/instances').every(r=>r.body.server_id===B))

})

test('host-scoped CE callers keep guards and immutable submitted jobs',()=>{
  const read=path=>readFileSync(new URL('../src/'+path,import.meta.url),'utf8')
  assert.match(read('contexts/HostScopeContext.tsx'),/routeServerId \?\? localScope/)
  assert.match(read('pages/ServerDetail.tsx'),/AgentServerDetail key=\{id\}/)
  for(const file of ['pages/Cron.tsx','pages/Alerts.tsx','pages/Runtimes.tsx','pages/Databases.tsx','components/docker/ContainersView.tsx','components/docker/DockerResourcesPanel.tsx'])assert.match(read(file),/lease\.current\(\)/,file)
  assert.match(read('pages/Backups.tsx'),/JSON\.stringify\(\[scopeServerId, tab, filters\]\)/)
})


test('HostScopeProvider topbar, deep link and browser navigation share one authoritative target',async t=>{
  const h=createHarness();t.after(()=>h.unmount())
  let location={pathname:'/sites',search:''}
  const m=await h.compile('../src/contexts/HostScopeContext.tsx',{
    '../api':{api:{listServers:async()=>servers}},
    'react-router':{useLocation:()=>location,useNavigate:()=>path=>{const url=new URL(path,'http://local');location={pathname:url.pathname,search:url.search}}},
  })
  const value=()=>h.tree.props.value
  h.render(m.HostScopeProvider,{children:null});await h.flush();assert.equal(value().scopeServerId,'all')
  value().setScopeServerId(A);h.render();assert.equal(value().selectedServer.id,A)
  location={pathname:`/servers/${A}`,search:'?tab=terminal&compose_attempt=old'};h.render()
  value().setScopeServerId(B);h.render();assert.equal(value().selectedServer.id,B)
  assert.equal(location.pathname,`/servers/${B}`);assert.equal(location.search,'?tab=terminal')
  location={pathname:`/servers/${A}`,search:'?tab=files'};h.render();assert.equal(value().selectedServer.id,A)
  location={pathname:`/servers/${B}`,search:'?tab=files'};h.render();assert.equal(value().selectedServer.id,B)
  value().setScopeServerId('all');h.render();assert.equal(location.pathname,'/servers');assert.equal(value().scopeServerId,'all')
})

test('a response for the wrong server is rejected even without an environment record',async()=>{
  await assert.rejects(readWebEnvironment(B,undefined,async()=>json(detection(A))),/主机不匹配/)
})

test('pure CE security previews never invoke enterprise requests',async t=>{
  const original=globalThis.fetch,requests=[];t.after(()=>{globalThis.fetch=original})
  globalThis.fetch=async(path)=>{requests.push(path);throw new Error('CE must not call EE')}
  const overrides={
    'react-router':{useNavigate:()=>()=>{}},
    '../../contexts/CapabilitiesContext':{useCapabilities:()=>({capabilities:{features:{security_baseline:false,observability_pro:false}}})},
    '../../theme/ThemeProvider':{useOpsHubTheme:()=>({resolved:'light'})},
  }
  for(const [file,exportName,props] of [
    ['security/SecurityWave56Tabs.tsx','CISBaselineTab',{servers,serverId:B}],
    ['security/SecurityWave56Tabs.tsx','WAFTamperTab',{servers,scopeServerId:B}],
  ]){
    const h=createHarness();t.after(()=>h.unmount())
    const m=await h.compile('../src/components/'+file,overrides)
    h.render(m[exportName],props);await h.flush()
  }
  assert.deepEqual(requests,[])
})


test('a form validation that finishes after switching hosts cannot submit the old database operation',async t=>{
  const original=globalThis.fetch,requests=[];t.after(()=>{globalThis.fetch=original})
  globalThis.fetch=async(path,init={})=>{requests.push({path,method:init.method});return json(path==='/api/servers'?servers:[])}
  const h=createHarness();t.after(()=>h.unmount())
  const m=await h.compile('../src/components/db/AddInstanceModal.tsx',{'../../api':{api,dbApi}})
  h.render(m.default,{open:true,scopeServerId:A,onClose(){}});await h.flush()
  const validation=deferred();h.forms()[0].validateFields=()=>validation.promise
  const pending=h.all().find(n=>n.type===h.ui.Button&&n.props.children==='测试连接并添加').props.onClick()
  h.render(m.default,{open:true,scopeServerId:B,onClose(){}});await h.flush()
  validation.resolve({host:'old-a',port:3306});await pending
  assert.equal(requests.some(r=>r.method==='POST'),false)
})
