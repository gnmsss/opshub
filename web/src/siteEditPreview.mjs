// Local-only comparison. Raw form/loaded values never enter the redacted result.
const wire = value => JSON.parse(JSON.stringify(value))
const equal = (a, b) => {
  if (a === b) return true
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object' || Array.isArray(a) !== Array.isArray(b)) return false
  const keys = Object.keys(a)
  return keys.length === Object.keys(b).length && keys.every(key => Object.hasOwn(b, key) && equal(a[key], b[key]))
}
const labels = {
  root: '网站目录', spa: '单页应用', upstream: '代理目标', preserve_host: '传递原始 Host 头',
  redirect_url: '跳转目标', redirect_code: '跳转方式', keep_path: '保留路径和参数',
  max_body_mb: '上传大小限制', gzip: 'Gzip 压缩', force_https: '强制 HTTPS',
  hsts: 'HSTS', extra: '自定义 Nginx 配置',
}
const baselineKeys = [
  'id', 'server_id', 'name', 'domains', 'type', 'config', 'created_at', 'updated_at',
  'cert_issuer', 'cert_domains', 'cert_not_after', 'cert_auto_renew', 'cert_error',
]
export function buildSiteEditPayload(site, formValues) {
  // Preserve the original PUT merge, including inactive config keys and the existing server.
  return wire({ ...formValues, server_id: site.server_id, config: { ...site.config, ...formValues.config } })
}
const selected = site => wire(Object.fromEntries(baselineKeys.map(key => [key, site[key]])))
export function matchesSiteEditBaseline(original, current) {
  return Boolean(original && current && equal(selected(original), selected(current)))
}
export function sameSiteEditPayload(a, b) { return equal(a, b) }
export function redactedSiteEditChanges(original, payload) {
  if (original.server_id !== payload.server_id) throw Error('站点不匹配')
  const rows = []
  if (!equal(original.domains, payload.domains)) rows.push('域名及顺序')
  if (!equal(original.type, payload.type)) rows.push('站点类型')
  const old = wire(original.config)
  for (const [key, label] of Object.entries(labels)) if (!equal(old[key], payload.config[key])) rows.push(label)
  const all = new Set([...Object.keys(old), ...Object.keys(payload.config)])
  if ([...all].some(key => !Object.hasOwn(labels, key) && !equal(old[key], payload.config[key]))) rows.push('其他配置')
  return rows
}
export function createSiteEditGuard() {
  let opened = false, original = null, stale = false, active = null, draft = 0
  return {
    reset(open, site) { opened = open; original = site ? selected(site) : null; stale = false; active = null; draft++ },
    checkBaseline(current) {
      if (opened && original && !matchesSiteEditBaseline(original, current) && !stale) { stale = true; active = null; draft++ }
      return stale
    },
    changed() { draft++ },
    begin() {
      if (!opened || stale || active) return null
      active = { draft }
      return active
    },
    current(token) { return opened && !stale && active === token && token.draft === draft },
    finish(token) { if (active !== token) return false; active = null; return true },
  }
}
