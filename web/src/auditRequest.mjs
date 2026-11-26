import { validateAuditPage } from './auditValidation.mjs'

// Audit-only lifecycle: timeout covers both HTTP headers and JSON consumption.
// The caller also fences late renders; the race rejects even if fetch ignores abort.
export async function readAuditPage(before, signal, fetcher = globalThis.fetch, timeoutMs = 15000) {
  const controller = new AbortController()
  let timer
  let rejectCanceled
  const canceled = new Promise((_, reject) => { rejectCanceled = reject })
  const cancel = () => {
    controller.abort()
    rejectCanceled(new Error('审计读取已取消或超时'))
  }
  signal?.addEventListener('abort', cancel, { once: true })
  timer = setTimeout(cancel, timeoutMs)
  if (signal?.aborted) cancel()
  try {
    const work = async () => {
      if (controller.signal.aborted) throw new Error('审计读取已取消')
      const response = await fetcher(`/api/audit-logs${before ? `?before=${before}` : ''}`, { method: 'GET', credentials: 'same-origin', cache: 'no-store', signal: controller.signal })
      if (!response.ok) throw new Error('审计读取失败')
      const data = await response.json()
      if (controller.signal.aborted) throw new Error('审计读取已取消')
      return validateAuditPage(data, before)
    }
    return await Promise.race([work(), canceled])
  } finally {
    clearTimeout(timer)
    signal?.removeEventListener('abort', cancel)
  }
}
