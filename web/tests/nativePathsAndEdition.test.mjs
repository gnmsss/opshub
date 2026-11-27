import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { editionBadge } from '../src/editionBadge.mjs'
import { validNativePath, nativeSetupFormConfig } from '../src/nativeSetupPaths.mjs'
import { validateNativePrepared } from '../src/nativeSetupReservation.mjs'
import { detectionState, readWebEnvironment } from '../src/webDetection.mjs'
import { validateSetupDiagnostic, setupDiagnosticText } from '../src/nativeSetup.mjs'

test('badge distinguishes compiled EE from licensed edition and legacy CE', () => {
  assert.equal(editionBadge('ee', 'ee').label, '✦ EE')
  assert.equal(editionBadge('ce', 'ee').label, 'EE · 未授权')
  assert.equal(editionBadge('ce', 'ee').tone, 'warn')
  assert.match(editionBadge('ce', 'ee').hint, /设置.*版本、更新与授权.*\.lic/)
  assert.equal(editionBadge('ce', 'ce').label, 'CE')
  assert.equal(editionBadge('ce').label, 'CE')
  assert.equal(editionBadge('ee').label, '✦ EE')
})

test('logo shell login and settings consume build identity only for presentation', () => {
  const src = (file) => readFileSync(new URL('../src/' + file, import.meta.url), 'utf8')
  assert.match(src('components/common/OpsHubLogo.tsx'), /editionBadge\(edition, buildEdition\)/)
  assert.match(src('components/common/OpsHubLogo.tsx'), /title=\{badge.hint\}/)
  assert.match(src('components/common/OpsHubLogo.tsx'), /var\(--oh-warn-soft\)/)
  assert.match(src('layouts/AppShell.tsx'), /buildEdition=\{capabilities.build_edition\}/)
  assert.match(src('pages/Login.tsx'), /buildEdition=\{bootstrap.build_edition\}/)
  assert.match(src('pages/Setup.tsx'), /buildEdition=\{bootstrap.build_edition\}/)
  assert.match(src('pages/Settings.tsx'), /editionBadge\(capabilities.edition, capabilities.build_edition\)/)
  assert.match(src('services/capabilities.ts'), /d.build_edition === undefined \|\| d.build_edition === 'ce' \|\| d.build_edition === 'ee'/)
  assert.doesNotMatch(src('components/common/QuotaMeter.tsx'), /build_edition|buildEdition/)
})

test('manual native paths survive normalized form and exact reservation binding', () => {
  const config = nativeSetupFormConfig({http_port:80, https_port:443, nginx_bin:'/www/server/nginx/sbin/nginx', nginx_conf_dir:'/www/server/panel/vhost/nginx'})
  assert.equal(config.nginx_bin, '/www/server/nginx/sbin/nginx')
  assert.equal(config.nginx_conf_dir, '/www/server/panel/vhost/nginx')
  const server = 'a'.repeat(16)
  const raw = {server_id:server,attempt_id:'b'.repeat(32),token:'c'.repeat(64),config_sha256:'d'.repeat(64),expires_at:Math.floor(Date.now()/1000)+300,previous_id:'',previous_status:'',config}
  assert.deepEqual(validateNativePrepared(raw, server, config).config, config)
  for (const key of ['nginx_bin', 'nginx_conf_dir']) {
    assert.throws(() => validateNativePrepared({...raw, config:{...config, [key]:'/tampered/path'}}, server, config))
    const missing = {...config}; delete missing[key]
    assert.throws(() => validateNativePrepared({...raw, config:missing}, server, config))
  }
  assert.equal(nativeSetupFormConfig({http_port:80,https_port:443}).nginx_bin, undefined)
  for (const p of ['nginx','/','/etc/../tmp','/x\ny','/x y','/x;id','/x$(id)','/x|y','/x`id`','/x//y','/x/./y']) {
    assert.equal(validNativePath(p), false, p)
    assert.throws(() => nativeSetupFormConfig({http_port:80,https_port:443,nginx_bin:p}))
  }
})

test('native option is available with ready control even when discovery misses', () => {
  const src = readFileSync(new URL('../src/components/web/EnvSetupModal.tsx', import.meta.url), 'utf8')
  assert.match(src, /<Radio value="native" disabled=\{control !== 'ready'\}/)
  assert.match(src, /mode === 'native' \|\| mode === 'docker' && state.dockerReady/)
  assert.match(src, /nativeSetupFormConfig\(values/)
  for (const key of ['nginx_bin', 'nginx_conf_dir']) assert.match(src, new RegExp(`name="${key}"`))
  assert.match(src, /r.detect\?\.native_nginx_bin/)
  assert.match(src, /r.detect\?\.native_conf_dir/)
  assert.match(src, /external_web_containers/)
  assert.doesNotMatch(src, /<Alert/)
})

test('read accepts OpenResty and unmapped container ports but rejects malformed detection', async () => {
  const detect = {docker:true,native_nginx:true,conf_d_included:true,docker_status:'verified',native_status:'verified',config_status:'include_verified',native_version:'1.27.1.2',native_nginx_bin:'/usr/local/openresty/nginx/sbin/nginx',native_nginx_conf:'/usr/local/openresty/nginx/conf/nginx.conf',native_conf_dir:'/usr/local/openresty/nginx/conf/conf.d',external_containers_status:'verified',external_web_containers:[{name:'third-party',image:'openresty/openresty',uses_web_ports:false,ports:[{private_port:80,type:'tcp'}]}]}
  const read = (d) => readWebEnvironment('a',undefined,async()=>({ok:true,json:async()=>({env:null,detect:d})}))
  assert.equal((await read(detect)).detect.native_version, '1.27.1.2')
  for (const patch of [{native_nginx_bin:'/x;id'},{native_conf_dir:'relative'},{native_candidates:[{path:'/usr/sbin/nginx',status:'not-installed'}]},{external_web_containers:[{}]}]) await assert.rejects(read({...detect,...patch}))
  assert.match(detectionState({native_status:'unknown',native_candidates:[{path:'/usr/sbin/nginx',status:'permission_denied'}]}).nativeText, /执行被拒绝.*\/usr\/sbin\/nginx/)
})

test('safe preflight reason is shown without arbitrary remote output', () => {
  const d = {schema_version:1,stage:'preflight',outcome:'not_started',directories:'not_attempted',common_config:'not_attempted',validation:'not_attempted',environment_save:'not_attempted',preflight_reason:'include_missing'}
  assert.deepEqual(validateSetupDiagnostic(d),d)
  assert.match(setupDiagnosticText(d), /未 include 指定的站点配置目录/)
  assert.equal(validateSetupDiagnostic({...d,preflight_reason:'untrusted remote output'}),null)
  assert.equal(validateSetupDiagnostic({...d,stage:'mkdir'}),null)
})
