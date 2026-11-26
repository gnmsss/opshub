import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { buildSiteEditPayload, createSiteEditGuard, matchesSiteEditBaseline, redactedSiteEditChanges, sameSiteEditPayload } from '../src/siteEditPreview.mjs'

const secret = {
  domain: 'dns-secret-canary.internal',
  proxy: 'https://old-user:old-secret@10.14.0.1/private?q=old-token#old-frag',
  nextProxy: 'https://new-user:new-secret@10.14.0.2/private-2?q=new-token#new-frag',
  root: '/private/root-canary',
  cert: 'certificate-alias-canary',
  extra: 'location /hidden { proxy_pass https://extra-secret-canary.internal/; }',
  unknownKey: 'arbitrary-private-key-canary',
}
const loaded = () => ({
  id: 11, server_id: 'secret-server-id', name: secret.domain, domains: [secret.domain, 'other.internal'],
  type: 'proxy', config: {
    root: secret.root, upstream: secret.proxy, redirect_url: 'https://redirect-canary.internal/private',
    preserve_host: true, gzip: true, max_body_mb: 50, force_https: false, hsts: false, extra: secret.extra,
    [secret.unknownKey]: 'unknown-value-canary',
  },
  cert_issuer: 'custom', cert_domains: [secret.cert], cert_not_after: 100,
  cert_auto_renew: false, cert_error: 'certificate-path-canary', created_at: 1, updated_at: 10, online: true,
})
const draft = site => ({server_id: 'stale-form-server', domains: [...site.domains], type: site.type, config: {upstream: site.config.upstream}})
const moduleSource = readFileSync(new URL('../src/siteEditPreview.mjs', import.meta.url), 'utf8')
const viewSource = readFileSync(new URL('../src/components/web/SiteFormModal.tsx', import.meta.url), 'utf8')
const pageSource = readFileSync(new URL('../src/pages/Sites.tsx', import.meta.url), 'utf8')

test('redacted comparison sees changes in raw hidden values and keeps original payload merge', () => {
  const site = loaded(), form = draft(site)
  assert.deepEqual(redactedSiteEditChanges(site, buildSiteEditPayload(site, form)), [])
  form.domains.reverse()
  form.config.upstream = secret.nextProxy
  form.config.root = '/private/new-root-canary'
  form.config.extra = 'location /new-hidden { return 302 https://new-extra-canary.internal/; }'
  form.config[secret.unknownKey] = 'changed-secret-canary'
  const payload = buildSiteEditPayload(site, form)
  assert.deepEqual(payload, {...form, server_id: site.server_id, config: {...site.config,...form.config}})
  const fields = redactedSiteEditChanges(site, payload)
  assert.deepEqual(fields, ['域名及顺序', '网站目录', '代理目标', '自定义 Nginx 配置', '其他配置'])
  const publicValue = JSON.stringify(fields)
  for (const canary of [...Object.values(secret),site.server_id,'10.14.0.','old-user','new-user','old-frag','new-frag','other.internal','new-token','unknown-value-canary','redirect-canary','changed-secret-canary','new-hidden']) {
    assert.ok(!publicValue.includes(canary))
  }
  assert.throws(() => redactedSiteEditChanges(site,{...payload,server_id:'other'}))
})

test('wire semantics preserve hidden retained fields and compare omitted values as sent', () => {
  const site = loaded()
  const payload = buildSiteEditPayload(site, {...draft(site),type:'static',config:{root:secret.root,upstream:undefined,spa:false}})
  const wire = JSON.parse(JSON.stringify({server_id:site.server_id,domains:site.domains,type:'static',config:{...site.config,root:secret.root,upstream:undefined,spa:false}}))
  assert.deepEqual(payload,wire)
  assert.deepEqual(redactedSiteEditChanges(site,payload),['站点类型','单页应用','代理目标'])
  assert.equal(payload.config.extra,site.config.extra)
  assert.ok(sameSiteEditPayload(payload,wire))
  assert.equal(sameSiteEditPayload(payload,{...wire,domains:wire.domains.slice().reverse()}),false)
  const previous = {...site,config:{...site.config}};delete previous.config.redirect_code
  assert.deepEqual(redactedSiteEditChanges(previous,buildSiteEditPayload(previous,{...draft(previous),config:{redirect_code:301}})),['跳转方式'])
})

test('baseline rejects cross-target, lost listing, update and raw changes even when revision is unchanged', () => {
  const site=loaded(), original=structuredClone(site)
  assert.equal(matchesSiteEditBaseline(site,{...original,online:false}),true)
  for (const other of [null,{...original,id:12},{...original,server_id:'other'},{...original,updated_at:11},{...original,domains:original.domains.slice().reverse()},{...original,config:{...original.config,upstream:secret.nextProxy}},{...original,cert_domains:['other-cert-canary']}]) {
    assert.equal(matchesSiteEditBaseline(site,other),false)
  }
})

test('mock delayed form validations cannot revive preview after edit, cancel, stale list or replacement target', async () => {
  const site=loaded(), guard=createSiteEditGuard(), observed=[], requests=[]
  const onlyLocalPreview = async validate => {
    const token=guard.begin()
    if (!token) return
    try {
      const values=await validate()
      if (guard.current(token)) observed.push(redactedSiteEditChanges(site,buildSiteEditPayload(site,values)))
    } finally { guard.finish(token) }
  }
  const editable=()=>guard.reset(true,site)
  editable()
  await onlyLocalPreview(async()=>draft(site))
  assert.deepEqual(observed,[[]])
  for (const invalidate of [
    ()=>guard.changed(),
    ()=>guard.reset(false,null),
    ()=>{assert.equal(guard.checkBaseline(null),true);assert.equal(guard.checkBaseline(site),true);assert.equal(guard.begin(),null)},
    ()=>guard.checkBaseline({...site,config:{...site.config,upstream:secret.nextProxy}}),
    ()=>guard.reset(true,{...site,id:12}),
  ]) {
    editable()
    let settle
    const delayed=onlyLocalPreview(()=>new Promise(resolve=>{settle=resolve}))
    assert.equal(guard.begin(),null)
    invalidate()
    settle({...draft(site),config:{upstream:secret.nextProxy}})
    await delayed
  }
  assert.deepEqual(observed,[[]])
  assert.deepEqual(requests,[])
  assert.doesNotMatch(moduleSource,/fetch|webApi|XMLHttpRequest/)
  const previewBranch = viewSource.slice(viewSource.indexOf("if (mode === 'preview') {"),viewSource.indexOf('if (previewPayload.current'))
  assert.match(previewBranch,/setPreview\(changes\)[\s\S]*return/)
  assert.doesNotMatch(previewBranch,/webApi|fetch|onClose/)
})

test('preview section never renders original/draft values, and save carries exactly compared values', () => {
  const section = viewSource.slice(viewSource.indexOf('<section aria-label="本地脱敏变更概览"'),viewSource.indexOf('</section>'))
  assert.match(section,/已改（值隐藏）/)
  assert.match(section,/没有可比较的输入变更/)
  assert.doesNotMatch(section,/site\.|config\.|domains|draft|previewPayload/)
  assert.match(viewSource,/title=\{site \? '编辑网站'/)
  assert.match(viewSource,/<div hidden=\{showingPreview \|\| blocked\} aria-hidden=/)
  assert.match(viewSource,/保存会提交至服务器，可能改变当前站点/)
  assert.match(viewSource,/服务器已返回保存确认/)
  assert.match(viewSource,/提交保存后才进入服务器现有的 Nginx 校验流程，概览不校验/)
  assert.match(viewSource,/const payload = buildSiteEditPayload\(site, v\)/)
  assert.match(viewSource,/redactedSiteEditChanges\(site, payload\)/)
  assert.match(viewSource,/await webApi.updateSite\(site.id, payload\)/)
  assert.match(viewSource,/if \(!guard.current\(attempt\)\) return/)
  assert.match(viewSource,/!sameSiteEditPayload\(previewPayload.current, payload\)/)
  assert.match(viewSource,/guard.reset\(false, null\)/)
  assert.match(pageSource,/currentSite=\{sitesKnown && !loading/)
  assert.match(pageSource,/generation !== loadEpoch.current/)
})
