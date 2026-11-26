const statuses = Object.freeze({
  command_exit_zero_unverified: {
    http: 200, ok: true,
    title: '旧恢复命令退出码为 0，恢复未核验',
    detail: '这不证明归档已完整读入，也不证明目标已恢复。请独立检查目标数据。',
  },
  not_dispatched: {
    http: 400, ok: false,
    title: '未发起数据库客户端恢复',
    detail: '主控确认此请求未发出数据库客户端命令。',
  },
  command_nonzero_partial_possible: {
    http: 400, ok: false,
    title: '旧恢复命令退出非零，可能已有部分变更',
    detail: '这不是回滚证明。请先检查目标的表结构和数据，不要直接重试。',
  },
  unknown: {
    http: 502, ok: false,
    title: '数据库恢复结果未确认',
    detail: '可能已有部分变更。请先检查目标，不要直接重试。',
  },
})
const result = status => ({ status, title: statuses[status].title, detail: statuses[status].detail })
const validID = id => Number.isSafeInteger(id) && id > 0

export function mysqlRestoreObservation(id, statusCode, raw) {
  if (!validID(id) || !raw || typeof raw !== 'object' || Array.isArray(raw) ||
      raw.record_id !== id || typeof raw.restore_outcome !== 'string' ||
      !Object.hasOwn(statuses, raw.restore_outcome)) return result('unknown')
  const observed = statuses[raw.restore_outcome]
  if (statusCode !== observed.http || raw.ok !== observed.ok) return result('unknown')
  return result(raw.restore_outcome)
}

// One explicit request; legacy responses, interruption and unrecognized
// details all remain unknown. Nothing is retried or displayed verbatim.
export async function requestMySQLRestore(id, send = globalThis.fetch) {
  if (!validID(id)) return result('unknown')
  try {
    const res = await send('/api/backup/records/' + id + '/restore', { method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error' })
    return mysqlRestoreObservation(id, res.status, await res.json())
  } catch {
    return result('unknown')
  }
}
