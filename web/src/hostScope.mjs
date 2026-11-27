export function effectiveServerId(scope, local) { return scope && scope !== 'all' ? scope : local }
export function scopeContains(scope, id) { return scope === 'all' || scope === id }
export function serverIdFromPath(path) {
  const match = /^\/servers\/([^/]+)\/?$/.exec(path)
  if (!match) return null
  try { return decodeURIComponent(match[1]) } catch { return null }
}
// URL is authoritative on deep links/back/forward. Topbar navigation is an
// explicit event, never a second effect competing to rewrite the route.
export function hostScopeLocation(path, search, scope) {
  if (!serverIdFromPath(path)) return null
  if (scope === 'all') return '/servers'
  const params = new URLSearchParams(search)
  const tab = params.get('tab')
  const common = new URLSearchParams()
  if (tab) common.set('tab', tab)
  return `/servers/${encodeURIComponent(scope)}${common.size ? `?${common}` : ''}`
}
export function scopedWebEnvs(envs, servers, scope) {
  const selected = servers.filter(s => scopeContains(scope, s.id))
  const byId = new Map(envs.map(e => [e.server_id, e]))
  return selected.map(s => ({ ...byId.get(s.id), server_id:s.id, server_name:s.name, online:s.online, env:byId.get(s.id)?.env ?? null }))
}
// Every begin revokes previous responses and delayed confirmations. Closing a
// component revokes all leases, including promises whose transport ignores abort.
export function createRequestScope() {
  let sequence = 0, controller = null, active = true
  const cancel = () => { sequence++; controller?.abort(); controller = null }
  return {
    open() { active = true },
    close() { active = false; cancel() },
    cancel,
    begin() {
      cancel()
      controller = new AbortController()
      const seq = sequence, signal = controller.signal
      return { signal, current: () => active && seq === sequence && !signal.aborted }
    },
  }
}
