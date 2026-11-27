import assert from 'node:assert/strict'
import test from 'node:test'
import { registerHooks, stripTypeScriptTypes } from 'node:module'
import { existsSync, readFileSync } from 'node:fs'
import { createHarness } from './hostScopeHarness.mjs'
import { parseDisplayIP, publicAddressHint, resolveServerDisplayIPs, serverAddressText } from '../src/serverIp.mjs'

registerHooks({resolve(specifier,context,next){
  if(specifier.startsWith('.') && context.parentURL){const url=new URL(specifier+'.ts',context.parentURL);if(existsSync(url))return next(url.href,context)}
  return next(specifier,context)
},load(url,context,next){
  if(url.endsWith('.ts'))return {format:'module',source:stripTypeScriptTypes(readFileSync(new URL(url),'utf8'),{mode:'transform'}),shortCircuit:true}
  return next(url,context)
}})
const {api,dbApi,dockerApi,backupApi,webApi,formatBytes}=await import('../src/api.ts')
const {wave1Api}=await import('../src/services/wave1Api.ts')
const {wave2Api}=await import('../src/services/wave2Api.ts')
const {wave5Api}=await import('../src/services/wave5Api.ts')
const A='0000111100001111', B='0000222200002222'
const servers=[
  {id:A,name:'服务器1',mode:'agent',online:true,remote_addr:'127.0.0.1',host:{hostname:'a',ip_addrs:['172.24.40.64']}},
  {id:B,name:'服务器2',mode:'agent',online:true,remote_addr:'::1',host:{hostname:'b',ip_addrs:['172.24.46.14']}},
]
const capabilities={edition:'ce',features:{},license:{status:'valid'},quotas:{managed_hosts:{limit:100,can_add:true},admin_seats:{},organizations:{limit:10},projects:{limit:10},resource_groups:{limit:10}}}
const caps=features=>({useCapabilities:()=>({capabilities:{...capabilities,features},activeOrgId:'default'})})
const router={useNavigate:()=>()=>{},useSearchParams:()=>[new URLSearchParams(),()=>{}]}
const deferred=()=>{let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b});return{promise,resolve,reject}}
const json=data=>new Response(JSON.stringify(data),{headers:{'content-type':'application/json'}})
function fetchMock(t,handler){
  const original=globalThis.fetch,requests=[];t.after(()=>{globalThis.fetch=original})
  globalThis.fetch=async(path,init={})=>{
    const req={path:String(path),method:init.method??'GET',body:init.body?JSON.parse(init.body):undefined}
    requests.push(req)
    return json(await handler(req))
  }
  return requests
}
const harness=(t,opts)=>{const h=createHarness(opts);t.after(()=>h.unmount());return h}
const field=(h,name)=>h.all().find(n=>n.type==='Form.Item'&&n.props.name===name)
const modal=(h,title)=>h.all().find(n=>n.type===h.ui.Modal&&n.props.title===title)
const button=(h,text,root)=>h.all(root).find(n=>n.type===h.ui.Button&&n.props.children===text)
const reads=path=>readFileSync(new URL('../src/'+path,import.meta.url),'utf8')

test('P1-1: recreate in a fixed scope uses its container host, without an unmounted server_id form field',async t=>{
  const requests=fetchMock(t,req=>req.path==='/api/servers'?servers:req.method==='POST'?{name:'web',new_id:'new-container'}:[])
  const h=harness(t),m=await h.compile('../src/components/docker/DockerResourcesPanel.tsx',{'../../api':{api},'../../services/wave5Api':{wave5Api}})
  const props={open:true,defaultServerId:B,recreateTarget:{id:'container-b',server_id:B,name:'web',image:'nginx'},onClose(){}}
  h.render(m.ContainerCreateRecreateModal,props);await h.flush()
  assert.equal(field(h,'server_id'),undefined)
  h.forms()[0].validateFields=async()=>({image:'nginx:stable',pull_image:true})
  modal(h,'重建容器 · web').props.onOk();await h.flush()
  assert.deepEqual(requests.filter(r=>r.method==='POST').map(r=>r.path),[`/api/servers/${B}/docker/containers/container-b/recreate`])
  h.render(m.ContainerCreateRecreateModal,{...props,defaultServerId:A});await h.flush()
  modal(h,'重建容器 · web').props.onOk();await h.flush()
  assert.equal(requests.filter(r=>r.method==='POST').length,1,'mismatched recreate target must fail closed')
})

test('P1-5: runtime creation locks B and rejects forged A or delayed validation from A',async t=>{
  let scope=B
  const requests=fetchMock(t,r=>r.path==='/api/runtimes/catalog'?{languages:[]}:r.method==='GET'?[]:{})
  const h=harness(t),m=await h.compile('../src/pages/Runtimes.tsx',{'../contexts/HostScopeContext':{useHostScope:()=>({servers,scopeServerId:scope})},'../services/wave2Api':{wave2Api}})
  h.render(m.ScopedRuntimesPage);await h.flush()
  const select=field(h,'server_id').props.children
  assert.equal(select.props.disabled,true);assert.deepEqual(select.props.options.map(o=>o.value),[B])
  const form=h.forms().at(-1),v={server_id:A,name:'app',language:'node',runtime_version:'20',root_dir:'/srv/app',start_argv_lines:'node\nserver.js',port:3000}
  form.setFieldsValue(v);modal(h,'新建托管应用实例').props.onOk();await h.flush()
  assert.equal(requests.some(r=>r.method==='POST'),false)
  form.setFieldsValue({...v,server_id:B});modal(h,'新建托管应用实例').props.onOk();await h.flush()
  assert.equal(requests.find(r=>r.method==='POST').body.server_id,B)
  scope=A;h.render();await h.flush()
  const validation=deferred();form.validateFields=()=>validation.promise
  modal(h,'新建托管应用实例').props.onOk();scope=B;h.render();validation.resolve(v);await h.flush()
  assert.equal(requests.filter(r=>r.method==='POST').length,1)
})

test('P1-5: Cron locks the host and scopes backup options and submitted job IDs to that host',async t=>{
  let scope=B
  const requests=fetchMock(t,r=>r.path==='/api/backup/jobs'?[{id:1,server_id:A,name:'A backup'},{id:2,server_id:B,name:'B backup'}]:r.method==='GET'?{items:[]}:{} )
  const h=harness(t),m=await h.compile('../src/pages/Cron.tsx',{'react-router':router,'../contexts/HostScopeContext':{useHostScope:()=>({servers,scopeServerId:scope})},'../services/wave2Api':{wave2Api},'../api':{backupApi}})
  h.render(m.default);await h.flush()
  const select=field(h,'server_id').props.children
  assert.equal(select.props.disabled,true);assert.deepEqual(select.props.options.map(o=>o.value),[B])
  const form=h.forms()[0];form.setFieldsValue({name:'backup',server_id:B,task_type:'backup_trigger',backup_job_id:1,cron_expr:'0 1 * * *'});h.render()
  assert.deepEqual(field(h,'backup_job_id').props.children.props.options.map(o=>o.value),[2])
  h.all().find(n=>n.type===h.ui.Modal).props.onOk();await h.flush();assert.equal(requests.some(r=>r.path==='/api/cron/jobs'&&r.method==='POST'),false)
  form.setFieldsValue({backup_job_id:2});h.all().find(n=>n.type===h.ui.Modal).props.onOk();await h.flush()
  assert.deepEqual(requests.find(r=>r.path==='/api/cron/jobs'&&r.method==='POST').body.payload,{backup_job_id:2})
  scope='all';h.render();await h.flush();form.setFieldsValue({server_id:A});h.render()
  assert.equal(field(h,'server_id').props.children.props.disabled,false)
  assert.deepEqual(field(h,'backup_job_id').props.children.props.options.map(o=>o.value),[1])
})

test('P1-6: fixed image pulls dispatch only B even if old local selection contains A; all retains multi-host pulls',async t=>{
  fetchMock(t,r=>r.path==='/api/servers'?servers:[])
  const pulls=[],h=harness(t),m=await h.compile('../src/components/docker/ImagesView.tsx',{'../../api':{api,dockerApi,formatBytes,streams:{pull:(...args)=>pulls.push(args)}}})
  h.render(m.default,{serverId:B});await h.flush()
  const target=()=>h.all().find(n=>n.type===h.ui.Select&&n.props.mode==='multiple')
  assert.equal(target().props.disabled,true);assert.deepEqual(target().props.value,[B]);assert.deepEqual(target().props.options.map(o=>o.value),[B])
  target().props.onChange([A]);h.all().find(n=>n.type===h.ui.Input&&n.props.autoFocus).props.onChange({target:{value:'nginx'}});h.render()
  h.all().find(n=>n.type===h.ui.Modal).props.onOk();h.render()
  h.all().find(n=>n.props.job).props.job.run(()=>{})
  assert.deepEqual(pulls[0][1],[B])
  h.render(m.default,{});await h.flush();assert.equal(target().props.disabled,false)
  target().props.onChange([A,B]);h.render();h.all().find(n=>n.type===h.ui.Modal).props.onOk();h.render()
  h.all().find(n=>n.props.job).props.job.run(()=>{});assert.deepEqual(pulls[1][1],[A,B])
})

test('P1-6: app deployment is disabled for offline B even with online A in inventory',async t=>{
  let scope=B
  fetchMock(t,r=>r.path==='/api/servers'?[servers[0],{...servers[1],online:false}]:[])
  const h=harness(t),m=await h.compile('../src/pages/Apps.tsx',{
    'react-router':router,'../contexts/HostScopeContext':{useHostScope:()=>({scopeServerId:scope})},'../contexts/CapabilitiesContext':caps({}),
    '../api':{api,dockerApi:{apps:async()=>({apps:[{id:'nginx',name:'Nginx',category:'Web',description:'web',params:[]}],apps_dir:''})}},'../services/wave5Api':{wave5Api:{listInstalledApps:async()=>[]}},
  })
  h.render(m.default);await h.flush()
  assert.ok(h.all().some(n=>n.props.title?.includes?.('当前作用域没有在线服务器')))
  assert.equal(button(h,'跨机部署').props.disabled,true)
  scope=A;h.render();assert.equal(button(h,'跨机部署').props.disabled,false)
  assert.equal(h.all().some(n=>n.props.title?.includes?.('当前作用域没有在线服务器')),false)
})

test('P1-7: CommandPalette resolves a host by VPC IP',async t=>{
  const c=harness(t),navigation=[],cmod=await c.compile('../src/components/common/CommandPalette.tsx',{
    'react-router':{useNavigate:()=>path=>navigation.push(path)},'../../contexts/HostScopeContext':{useHostScope:()=>({servers,setScopeServerId:id=>navigation.push(id)})},
    '../../contexts/CapabilitiesContext':caps({}),'../../utils/serverIp':{resolveServerDisplayIPs,serverAddressText},'../../api':{webApi:{sites:async()=>[]},dockerApi:{overview:async()=>({containers:[]})}},
  })
  c.render(cmod.default,{open:true,onClose(){}});await c.flush()
  c.all().find(n=>n.type===c.ui.Input).props.onChange({target:{value:'172.24.46.14'}});c.render()
  const matches=c.all().filter(n=>n.type==='button');assert.equal(matches.length,1);matches[0].props.onClick()
  assert.deepEqual(navigation,[B,`/servers/${B}`])
})

test('P2-4: every scoped dialog releases closed handles, destroys live ones, and revokes stale callbacks',async t=>{
  const h=harness(t),m=await h.compile('../src/hooks/useScopedModal.ts');let scope=A,api,calls=0,closed=0
  const Component=()=>{api=m.useScopedModal(scope);return null}
  h.render(Component)
  const stale=api
  for(const method of ['confirm','info','warning','error','success']){
    api[method]({onOk:()=>calls++,afterClose:()=>closed++})
    h.confirmations.at(-1).close()
    api[method]({onOk:()=>calls++,onCancel:()=>calls++})
  }
  scope=B;h.render()
  assert.equal(closed,5)
  for(let i=0;i<h.confirmations.length;i++)assert.equal(h.confirmations[i].destroyCalls,i%2===0?0:1)
  for(const item of h.confirmations){await item.onOk?.();await item.onCancel?.()}
  assert.equal(calls,0)
  const count=h.confirmations.length;await stale.error({onOk:()=>calls++})
  assert.equal(h.confirmations.length,count,'old async closures cannot open a new host dialog')
  api.info({onOk:()=>calls++});await h.confirmations.at(-1).onOk();assert.equal(calls,1)
})

test('P2-5: compressed non-GUA IPv6 is never promoted as public provenance',()=>{
  for(const ip of ['20::1','2::1','3fff::1','2001:db8::1'])assert.equal(parseDisplayIP(ip).public,false)
  assert.equal(parseDisplayIP('2606:4700::1111').public,true)
  assert.equal(resolveServerDisplayIPs({remote_addr:'20::1',host:{ip_addrs:['172.24.46.14']}}).privateIP,'172.24.46.14')
})

test('P2-5: host counts follow all/A/B and pending metadata validation cannot post to A after switching B',async t=>{
  let scope='all';const inventory=[servers[0],{...servers[1],online:false}],requests=fetchMock(t,r=>[])
  const h=harness(t),m=await h.compile('../src/pages/Servers.tsx',{
    'react-router':router,'../contexts/HostScopeContext':{useHostScope:()=>({scopeServerId:scope,refreshServers:async()=>{}})},
    '../contexts/CapabilitiesContext':caps({}),'../utils/serverIp':{resolveServerDisplayIPs,publicAddressHint},'../metricValidity.mjs':{readAgentMetricServers:async()=>inventory},
    '../api':{api},'../services/wave1Api':{wave1Api},
  })
  h.render(m.default);await h.flush()
  const counts=()=>h.all().find(n=>n.type===h.ui.Segmented&&n.props.options?.[0]?.value==='all').props.options.map(o=>o.label)
  assert.deepEqual(counts(),['全部 (2)','在线 (1)','离线 (1)'])
  scope=A;h.render();assert.deepEqual(counts(),['全部 (1)','在线 (1)','离线 (0)'])
  const table=h.all().find(n=>n.type===h.ui.Table&&n.props.rowKey==='id'&&n.props.columns.some(c=>c.key==='actions'))
  const actions=table.props.columns.find(c=>c.key==='actions').render(null,servers[0])
  h.all(actions).find(n=>n.type===h.ui.Tooltip&&n.props.title==='分组与标签').props.children.props.onClick();h.render()
  const validation=deferred(),metaForm=h.forms().find(f=>f.fields.name===servers[0].name);assert.ok(metaForm)
  metaForm.validateFields=()=>validation.promise
  h.all().find(n=>n.type===h.ui.Modal&&n.props.open&&n.props.onOk).props.onOk()
  scope=B;h.render();assert.deepEqual(counts(),['全部 (1)','在线 (0)','离线 (1)'])
  validation.resolve({name:'old A'});await h.flush()
  assert.equal(requests.some(r=>r.method!=='GET'),false)
})

test('P2-6: database modal retains offline host names, refuses submission and handles inventory failure',async t=>{
  let fail=false
  const requests=fetchMock(t,r=>{if(fail)throw new Error('inventory unavailable');return r.path==='/api/servers'?[servers[0],{...servers[1],online:false}]:[]})
  const h=harness(t),m=await h.compile('../src/components/db/AddInstanceModal.tsx',{'../../api':{api,dbApi}})
  h.render(m.default,{open:true,scopeServerId:B,onClose(){}});await h.flush()
  const select=h.all().find(n=>n.type===h.ui.Select)
  assert.equal(select.props.disabled,true);assert.deepEqual(select.props.options,[{value:B,label:'服务器2 (离线)'}])
  const submit=button(h,'测试连接并添加');assert.equal(submit.props.disabled,true);await submit.props.onClick()
  assert.deepEqual(requests.map(r=>r.path),['/api/servers'])
  h.render(m.default,{open:false,scopeServerId:B,onClose(){}});fail=true
  h.render(m.default,{open:true,scopeServerId:B,onClose(){}});await h.flush()
  assert.ok(h.all().some(n=>n.props.title?.includes?.('无法读取主机列表')))
  assert.equal(button(h,'测试连接并添加').props.disabled,true)
})

test('P2-3: Alerts sends the current server_id and discards late A counts when B is selected',async t=>{
  let scope=A;const old=deferred()
  const requests=fetchMock(t,r=>r.path.includes('/alerts/events')?(r.path.includes(A)?old.promise:{events:[],summary:{active_total:0,critical:0,warning:0,info:0}}):{})
  const h=harness(t),m=await h.compile('../src/pages/Alerts.tsx',{'react-router':router,'../contexts/HostScopeContext':{useHostScope:()=>({scopeServerId:scope,servers})},'../contexts/CapabilitiesContext':caps({}),'../services/wave2Api':{wave2Api}})
  h.render(m.default);scope=B;h.render();await h.flush()
  old.resolve({events:[],summary:{active_total:77,critical:77,warning:0,info:0}});await h.flush()
  assert.ok(requests.some(r=>r.path.includes(`server_id=${B}`)))
  assert.deepEqual(h.all().filter(n=>n.type===h.ui.Statistic).slice(0,3).map(n=>n.props.value),[0,0,0])
})
