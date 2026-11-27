import test from 'node:test'
import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'
import { createServer } from 'vite'
import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'

test('rendered OpsHubLogo and fetched capabilities preserve all three edition states', async () => {
  const vite = await createServer({ root: fileURLToPath(new URL('..', import.meta.url)), server: { middlewareMode: true, watch: null }, appType: 'custom' })
  const originalFetch = globalThis.fetch
  try {
    const { default: Logo } = await vite.ssrLoadModule('/src/components/common/OpsHubLogo.tsx')
    const api = await vite.ssrLoadModule('/src/services/capabilities.ts')
    for (const [edition, buildEdition, label] of [['ce','ce','CE'],['ce','ee','EE · 未授权'],['ee','ee','✦ EE']]) {
      const snapshot = { ...api.createFallbackCapabilities(), edition, build_edition:buildEdition }
      const boot = { ...api.DEFAULT_PUBLIC_BOOTSTRAP, edition, build_edition:buildEdition }
      const calls = []
      globalThis.fetch = async (url) => { calls.push(url); return {ok:true,json:async()=>url==='/api/public/bootstrap'?boot:snapshot} }
      const got = await api.fetchSystemCapabilities()
      const publicBoot = await api.fetchPublicBootstrap()
      assert.equal(got.isFallback,false)
      assert.equal(got.capabilities.build_edition,buildEdition)
      assert.equal(publicBoot.build_edition,buildEdition)
      assert.equal(got.capabilities.edition,edition)
      assert.equal(got.capabilities.features.sso,false)
      assert.equal(got.capabilities.quotas.managed_hosts.limit,3)
      assert.deepEqual(calls,['/api/system/capabilities','/api/public/bootstrap'])
      const html = renderToStaticMarkup(React.createElement(Logo,{edition:got.capabilities.edition,buildEdition:got.capabilities.build_edition}))
      assert.ok(html.includes('>'+label+'</span>'),html)
      if(buildEdition==='ee' && edition==='ce') {
        assert.ok(html.includes('var(--oh-warn-soft)'))
        assert.ok(html.includes('var(--oh-sidebar-warn)'))
        assert.ok(html.includes('版本、更新与授权'))
        const light = renderToStaticMarkup(React.createElement(Logo,{edition,buildEdition,onDarkSurface:false}))
        assert.ok(light.includes('color:var(--oh-warn)'))
      }
      const hidden = renderToStaticMarkup(React.createElement(Logo,{edition,buildEdition,hideBadge:true}))
      assert.ok(!hidden.includes('>'+label+'</span>'))
    }
  } finally { globalThis.fetch=originalFetch;await vite.close() }
})
