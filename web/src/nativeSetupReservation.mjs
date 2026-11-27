import { validNativePath } from './nativeSetupPaths.mjs'
import { validateSetupDiagnostic } from './nativeSetup.mjs'
const hex = (s, n) => typeof s === 'string' && new RegExp(`^[a-f0-9]{${n}}$`).test(s)
const int = (n) => Number.isSafeInteger(n) && n >= 0
const object = (v) => v !== null && typeof v === 'object' && !Array.isArray(v)
const exact = (v, keys) => object(v) && Object.keys(v).sort().join() === keys.sort().join()
const fail = () => { throw new Error('本机 Nginx 设置状态或回执无效；请重新读取，勿重复派发。') }
export function validateNativeAttempt(a, serverId) {
  if (!exact(a, ['id','server_id','status','created_at','started_at','finished_at','config_sha256','previous_id','diagnostic']) || !hex(a.id,32) || a.server_id !== serverId || !hex(a.server_id,16) || !hex(a.config_sha256,64) || !(a.previous_id === '' || hex(a.previous_id,32)) || a.previous_id === a.id || ![a.created_at,a.started_at,a.finished_at].every(int) || a.created_at === 0) fail()
  if (a.started_at && a.started_at < a.created_at || a.finished_at && a.finished_at < Math.max(a.created_at,a.started_at)) fail()
  if (a.status === 'reserved') { if (a.started_at || a.finished_at) fail() }
  else if (a.status === 'dispatching') { if (!a.started_at || a.finished_at) fail() }
  else if (a.status === 'not_started') { if (a.started_at || !a.finished_at) fail() }
  else if (a.status === 'completed' || a.status === 'needs_review') { if (!a.started_at || !a.finished_at) fail() }
  else if (a.status === 'unknown') { if (!a.finished_at) fail() }
  else fail()
  if (a.diagnostic !== null && !validateSetupDiagnostic(a.diagnostic)) fail()
  if (['reserved','dispatching','completed','unknown'].includes(a.status) && a.diagnostic !== null) fail()
  if (a.diagnostic !== null && (a.status === 'not_started' ? a.diagnostic.outcome !== 'not_started' : a.diagnostic.outcome !== 'needs_review')) fail()
  return structuredClone(a)
}
export function validateNativeStatus(raw, id) {
  if (!exact(raw,['server_id','can_prepare','reason','latest']) || raw.server_id !== id || !hex(id,16) || typeof raw.can_prepare !== 'boolean') fail()
  const latest = raw.latest === null ? null : validateNativeAttempt(raw.latest,id)
  const s = latest?.status
  if (raw.can_prepare) { if (raw.reason !== 'ready' || latest && !['not_started','completed'].includes(s)) fail() }
  else if (!(raw.reason === 'unsupported' || raw.reason === 'active' && ['reserved','dispatching'].includes(s) || raw.reason === 'needs_review' && s === 'needs_review' || raw.reason === 'unknown' && s === 'unknown' || raw.reason === 'audit_unconfirmed' && ['not_started','completed','needs_review','unknown'].includes(s))) fail()
  return { ...raw, latest }
}
export function validateNativePrepared(raw, id, config, now = Date.now()) {
  if (!exact(raw,['server_id','attempt_id','token','expires_at','config_sha256','previous_id','previous_status','config']) || raw.server_id !== id || !hex(id,16) || !hex(raw.attempt_id,32) || !hex(raw.token,64) || !hex(raw.config_sha256,64) || !Number.isSafeInteger(raw.expires_at) || raw.expires_at * 1000 <= now || raw.expires_at * 1000 > now + 310000 || !(raw.previous_id === '' || hex(raw.previous_id,32)) || raw.previous_id === raw.attempt_id || !(raw.previous_id === '' ? raw.previous_status === '' : ['not_started','completed'].includes(raw.previous_status))) fail()
  const paths = ['nginx_bin','nginx_conf_dir']
  if (!exact(raw.config,['mode','base_dir','http_port','https_port', ...paths.filter((k) => Object.hasOwn(raw.config ?? {},k))]) || raw.config.mode !== 'native' || ['mode','base_dir','http_port','https_port'].some((k) => raw.config[k] !== config[k]) || paths.some((k) => (raw.config[k] ?? '') !== (config[k] ?? '') || raw.config[k] !== undefined && !validNativePath(raw.config[k]))) fail()
  return structuredClone(raw)
}
async function request(path, method, body, signal, fetcher, timeoutMs) {
  const controller = new AbortController()
  let rejectCancel
  const canceled = new Promise((_, reject) => { rejectCancel = reject })
  const cancel = () => { controller.abort(); rejectCancel(new Error('读取或准备未确认，需重新读取状态。')) }
  const timer = setTimeout(cancel,timeoutMs)
  signal?.addEventListener('abort',cancel,{once:true})
  if(signal?.aborted) cancel()
  try {
    const work = async () => {
      if(controller.signal.aborted) throw new Error('已取消')
      const r = await fetcher(path,{method,credentials:'same-origin',cache:'no-store',headers:body ? {'Content-Type':'application/json'} : undefined,body:body ? JSON.stringify(body) : undefined,signal:controller.signal})
      if(!r.ok) throw new Error('状态读取或准备被拒绝，请重新读取状态；不会自动重试。')
      const data = await r.json()
      if(controller.signal.aborted) throw new Error('已取消')
      return data
    }
    return await Promise.race([work(),canceled])
  } finally { clearTimeout(timer); signal?.removeEventListener('abort',cancel) }
}
export const nativeSetupApi = {
  status: async (id,signal,fetcher=globalThis.fetch) => validateNativeStatus(await request(`/api/servers/${encodeURIComponent(id)}/web/native-setup`,'GET',null,signal,fetcher,30000),id),
  prepare: async (id,config,signal,fetcher=globalThis.fetch) => validateNativePrepared(await request(`/api/servers/${encodeURIComponent(id)}/web/native-setup/prepare`,'POST',config,signal,fetcher,30000),id,config),
}
