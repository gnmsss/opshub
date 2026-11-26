// Dependency-free: safe to test without loading the application or packages.
export const auditOutcomeLabels = Object.freeze({
  pending: '完成未确认',
  legacy_recorded: '历史 HTTP 状态已记录',
  response_recorded: '响应已记录',
  interrupted: '请求中断',
})
const integer = (v, min = 0) => Number.isSafeInteger(v) && v >= min
const object = v => v !== null && typeof v === 'object' && !Array.isArray(v)
const text = v => typeof v === 'string'
function fail() { throw new Error('审计响应无法核验，请重新读取；不能视为没有记录。') }
export function validateAuditPage(value, before = 0) {
  if (!integer(before) || !object(value) || !Array.isArray(value.entries) || value.entries.length > 50) fail()
  const health = value.health
  if (!object(health) || typeof health.degraded !== 'boolean' || !integer(health.start_failures) || !integer(health.finish_failures) || !integer(health.last_failure_at)) fail()
  if ((health.start_failures > 0 || health.finish_failures > 0) && (!health.degraded || !health.last_failure_at)) fail()
  if (health.degraded !== (health.start_failures > 0 || health.finish_failures > 0) || (!health.degraded && health.last_failure_at !== 0)) fail()
  let previous = before || Infinity
  for (const row of value.entries) {
    if (!object(row) || !integer(row.id, 1) || row.id >= previous || !integer(row.created_at, 1) || !integer(row.actor_id, 1) || !text(row.username) || !text(row.action) || !text(row.target) || !integer(row.http_status) || (row.http_status !== 0 && (row.http_status < 200 || row.http_status > 599)) || !text(row.outcome) || !Object.hasOwn(auditOutcomeLabels, row.outcome) || !integer(row.finished_at)) fail()
    if (row.outcome === 'pending' || row.outcome === 'legacy_recorded') {
      if (row.finished_at !== 0 || (row.outcome === 'legacy_recorded' && row.http_status === 0) || (row.outcome === 'pending' && row.http_status !== 0)) fail()
    } else if (!row.finished_at || row.finished_at < row.created_at || (row.outcome === 'response_recorded' && row.http_status === 0)) fail()
    previous = row.id
  }
  if (value.next_before !== undefined && (!integer(value.next_before, 1) || value.entries.length !== 50 || value.next_before !== previous)) fail()
  return structuredClone(value)
}
