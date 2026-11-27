import { validateNativeAttempt } from './nativeSetupReservation.mjs'
const stages = ['control', 'preflight', 'mkdir', 'common_config', 'version', 'validation', 'save_environment']
const laterStages = ['list_sites', 'reapply_site', 'reapply_interrupted', 'final_reload']
const preflightReasons = { binary_missing: '指定的 Nginx 可执行文件不存在', binary_permission_denied: 'Agent 用户没有执行指定 Nginx 文件的权限', config_permission_denied: 'Agent 用户没有读取主配置文件的权限', invalid_path: 'Nginx 路径格式不合法', binary_unavailable: 'Nginx 可执行文件无法运行，请核对路径和 Agent 用户的执行权限', config_missing: '该 Nginx 的主配置不存在', config_unreadable: '主配置不可读，请核对 Agent 用户的权限', include_missing: '主配置未 include 指定的站点配置目录' }
export function validateSetupDiagnostic(d) {
  if (!d || typeof d !== 'object' || Array.isArray(d)) return null
  const later = laterStages.includes(d.stage)
  const keys = ['schema_version', 'stage', 'outcome', 'directories', 'common_config', 'validation', 'environment_save', ...(later ? ['reapplication'] : [])]
  if (d.preflight_reason !== undefined) {
    if (d.stage !== 'preflight' || !Object.hasOwn(preflightReasons, d.preflight_reason)) return null
    keys.push('preflight_reason')
  }
  if (Object.keys(d).sort().join() !== keys.sort().join() || d.schema_version !== 1 || (!later && !stages.includes(d.stage))) return null
  if (later) {
    if (d.outcome !== 'needs_review' || d.directories !== 'acknowledged' || d.common_config !== 'acknowledged' || d.validation !== 'passed' || d.environment_save !== 'acknowledged') return null
    const r = d.reapplication
    if (!r || typeof r !== 'object' || Array.isArray(r) || Object.keys(r).sort().join() !== ['total', 'attempted', 'acknowledged', 'failed_site_id', 'final_reload'].sort().join()) return null
    if (![r.attempted, r.acknowledged].every((v) => Number.isSafeInteger(v) && v >= 0) || typeof r.failed_site_id !== 'string' || !/^[0-9]*$/.test(r.failed_site_id) || r.failed_site_id.length > 20) return null
    if (d.stage === 'list_sites') {
      if (r.total !== null || r.attempted !== 0 || r.acknowledged !== 0 || r.failed_site_id !== '' || r.final_reload !== 'not_attempted') return null
    } else {
      if (!Number.isSafeInteger(r.total) || r.total < 0) return null
      if (d.stage === 'reapply_site' && (r.total < 1 || r.attempted !== r.acknowledged + 1 || r.attempted > r.total || !/^[1-9][0-9]{0,18}$/.test(r.failed_site_id) || (r.failed_site_id.length === 19 && r.failed_site_id > '9223372036854775807') || r.final_reload !== 'not_attempted')) return null
      if (d.stage === 'reapply_interrupted' && (r.total < 1 || r.attempted !== r.acknowledged || r.attempted >= r.total || r.failed_site_id !== '' || r.final_reload !== 'not_attempted')) return null
      if (d.stage === 'final_reload' && (r.attempted !== r.total || r.acknowledged !== r.total || r.failed_site_id !== '' || !['not_attempted', 'unknown'].includes(r.final_reload))) return null
    }
    return { ...d, reapplication: { ...r } }
  }
  const expected = {
    control: ['not_started', 'not_attempted', 'not_attempted', 'not_attempted', 'not_attempted'],
    preflight: ['not_started', 'not_attempted', 'not_attempted', 'not_attempted', 'not_attempted'],
    mkdir: ['needs_review', 'unknown', 'not_attempted', 'not_attempted', 'not_attempted'],
    common_config: ['needs_review', 'acknowledged', 'unknown', 'not_attempted', 'not_attempted'],
    version: ['needs_review', 'acknowledged', 'acknowledged', 'not_attempted', 'not_attempted'],
    validation: ['needs_review', 'acknowledged', 'acknowledged', 'unknown', 'not_attempted'],
    save_environment: ['needs_review', 'acknowledged', 'acknowledged', 'passed', 'unknown'],
  }[d.stage]
  return ['outcome', 'directories', 'common_config', 'validation', 'environment_save'].every((k, i) => d[k] === expected[i]) ? { ...d } : null
}
export function setupDiagnosticText(d) {
  const v = validateSetupDiagnostic(d)
  if (!v) return '结果未知或缺少有效阶段诊断。可能已写入配置，需人工核查；不要自动重试。不能据此判断原配置是否保留或后续网站步骤是否执行。'
  if (v.reapplication) {
    const r = v.reapplication
    const detail = v.stage === 'list_sites' ? '网站列表读取未完成，总数未知。'
      : v.stage === 'reapply_site' ? `网站重应用在网站 ID ${r.failed_site_id} 未确认成功：共 ${r.total} 个，已调用重应用处理 ${r.attempted} 次，其中 ${r.acknowledged} 个曾返回成功回执。调用处理不证明已派发远端操作。未继续后续网站或最终 reload。`
        : v.stage === 'reapply_interrupted' ? `下一网站重应用前已中断：共 ${r.total} 个，已调用 ${r.attempted} 次且曾返回成功回执，余下网站及最终 reload 未尝试。`
          : `共 ${r.total} 个网站重应用曾返回成功回执；${r.final_reload === 'not_attempted' ? '最终 reload 调用前已中断，未尝试本次最终 reload。' : '最终 reload 已调用但结果未知。'}`
    const effects = v.stage === 'list_sites' ? '本次尚未尝试网站重应用或最终 reload；公共配置写入已返回成功。' : '已尝试的网站可能已写入配置、尝试内部恢复或触发 reload。'
    return `${detail}环境记录已返回保存成功，但不是当前状态证明。${effects}需人工核查，不保证已恢复，不是整体原子回滚。不要自动重试。`
  }
  const labels = { control: '控制通道', preflight: '前置检查', mkdir: '创建目录', common_config: '写入公共配置', version: '版本检查', validation: '配置验证', save_environment: '保存环境记录' }
  return `${labels[v.stage]}阶段未完成。${v.preflight_reason ? preflightReasons[v.preflight_reason] + '。' : ''}${v.outcome === 'not_started' ? '此回执确认本次尚未尝试目录或公共配置写入。' : '可能已创建目录或写入公共配置，需人工核查。'}未执行自动恢复或回滚；不要自动重试。`
}

// A native-only, one-shot request. Repeated subscriptions replay evidence, never POST again.
export function createNativeSetupRun(id, body, fetcher = globalThis.fetch, timeoutMs = 180000, prepared) {
  let promise
  const events = []
  const listeners = new Set()
  const emit = (e) => { events.push(e); for (const listener of listeners) listener(e) }
  return (on) => {
    for (const e of events) on(e)
    listeners.add(on)
    if (!promise) promise = (async () => {
      const controller = new AbortController()
      let timer
      let doneEvent = false
      let ended = false
      let progressShown = false
      const timeout = new Promise((_, reject) => { timer = setTimeout(() => { controller.abort(); reject(new Error('等待已超时，服务端可能继续。结果未知，请人工核查，不要重试。')) }, timeoutMs) })
      const work = async () => {
        const res = await fetcher(`/api/servers/${encodeURIComponent(id)}/web/env`, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), signal: controller.signal })
        if (!res.ok || !res.body) throw new Error('未取得完整执行回执；结果未知，请人工核查，不要重试。')
        const reader = res.body.getReader()
        const decoder = new TextDecoder('utf-8', { fatal: true })
        let buffer = '', bytes = 0
        for (;;) {
          const { value, done } = await reader.read()
          if (controller.signal.aborted) throw new Error('结果未知')
          bytes += value?.byteLength ?? 0
          if (bytes > 2 * 1024 * 1024) throw new Error('回执超限，结果未知，请人工核查。')
          buffer += decoder.decode(value, { stream: !done })
          let pos
          while ((pos = buffer.indexOf('\n')) >= 0) {
            const line = buffer.slice(0, pos).trim(); buffer = buffer.slice(pos + 1)
            if (!line) continue
            const e = JSON.parse(line)
            if (ended || !e || typeof e !== 'object') throw new Error('回执顺序不正确')
            if (e.type === 'end') { if (!doneEvent) throw new Error('缺少完成回执'); ended = true; continue }
            if (e.server_id !== id || doneEvent) throw new Error('回执目标或顺序不匹配')
            if (e.type === 'log' && typeof e.data === 'string') {
              if (!progressShown) { progressShown = true; emit({ type: 'log', server_id: id, data: '已收到执行进度，正在等待完整回执。本视图不展示远端原始日志；进度不代表成功。' }) }
            }
            else if (e.type === 'done' && typeof e.ok === 'boolean' && typeof e.error === 'string') {
              if (e.ok && (e.error !== '' || e.setup_diagnostic !== undefined)) throw new Error('成功回执字段冲突')
              let diagnostic = e.ok ? undefined : validateSetupDiagnostic(e.setup_diagnostic)
              if (prepared) {
                const a = validateNativeAttempt(e.setup_attempt, id)
                if (a.id !== prepared.attempt_id || a.config_sha256 !== prepared.config_sha256 || a.previous_id !== prepared.previous_id || e.ok && a.status !== 'completed' || !e.ok && a.status === 'completed') throw new Error('持久执行回执不匹配')
                if (a.status === 'reserved' || a.status === 'dispatching' || a.status === 'unknown') throw new Error('执行结果尚未可靠保存')
                const canonical = (v) => JSON.stringify(v, v && typeof v === 'object' ? Object.keys(v).sort() : undefined)
                if (e.setup_diagnostic !== undefined && (!diagnostic || canonical(diagnostic) !== canonical(a.diagnostic) || canonical(diagnostic.reapplication) !== canonical(a.diagnostic?.reapplication))) throw new Error('阶段诊断与持久证据冲突')
                diagnostic = a.diagnostic
              }
              doneEvent = true
              // Defer the terminal event until the complete end marker and EOF.
              terminal = { type: 'done', server_id: id, ok: e.ok, error: e.ok ? '' : '本次配置未确认成功，请查看阶段诊断。', setup_diagnostic: diagnostic }
            } else throw new Error('回执格式不正确')
          }
          if (done) break
        }
        if (buffer.trim() || !doneEvent || !ended) throw new Error('执行流不完整，结果未知，请人工核查，不要重试。')
        emit(terminal)
      }
      let terminal
      try { await Promise.race([work(), timeout]) }
      catch { throw new Error('未取得完整可信回执或等待已超时。结果未知，服务端可能继续；请人工核查，不要重试。') }
      finally { clearTimeout(timer); controller.abort() }
    })()
    return promise.finally(() => listeners.delete(on))
  }
}
