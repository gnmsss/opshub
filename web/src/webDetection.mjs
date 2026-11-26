// Display evidence only; false legacy flags never prove software absence.
export function detectionState(raw) {
  const d = raw ?? {}
  const docker = ['verified', 'unknown', 'not_checked'].includes(d.docker_status) ? d.docker_status : 'not_checked'
  const native = ['verified', 'path_missing', 'unknown', 'not_checked'].includes(d.native_status) ? d.native_status : 'not_checked'
  const config = ['include_verified', 'include_missing', 'file_missing', 'unknown', 'not_checked'].includes(d.config_status) ? d.config_status : 'not_checked'
  const dockerReady = docker === 'verified' && d.docker === true
  const nativeReady = native === 'verified' && d.native_nginx === true && config === 'include_verified' && d.conf_d_included === true
  const nativeText = native === 'path_missing'
    ? 'Agent 执行环境的 PATH 未找到 nginx，不代表整台机器未安装。'
    : native === 'verified' && d.native_nginx === true
      ? '已确认本机 Nginx 命令可执行。'
      : native === 'unknown' ? 'Nginx 检测结果未知，可能存在权限、通信或执行错误。' : 'Nginx 待检测。'
  const configText = config === 'include_verified' && d.conf_d_included === true
    ? '完整读取的配置中匹配到 conf.d include 指令；不等于完整配置校验。'
    : config === 'include_missing' ? '完整读取的固定配置文件未匹配到所需 conf.d include 指令。'
      : config === 'file_missing' ? '固定 Nginx 配置路径未找到；不代表 Nginx 未安装。'
        : config === 'unknown' ? '配置读取结果未知，不能判定 include 是否缺失。' : '配置待检测。'
  return { dockerReady, nativeReady, nativeText, configText,
    dockerText: dockerReady ? 'Docker 检测已确认。' : docker === 'unknown' ? 'Docker 检测结果未知，不代表未安装。' : 'Docker 待检测。' }
}

// Dedicated read, bounded through JSON parsing even when a transport ignores abort.
export async function readWebEnvironment(id, signal, fetcher = globalThis.fetch, timeoutMs = 45000) {
  const controller = new AbortController()
  let rejectCanceled
  const canceled = new Promise((_, reject) => { rejectCanceled = reject })
  const cancel = () => { controller.abort(); rejectCanceled(new Error('网站环境读取已取消或超时，请重新检测。')) }
  signal?.addEventListener('abort', cancel, { once: true })
  const timer = setTimeout(cancel, timeoutMs)
  if (signal?.aborted) cancel()
  try {
    const work = async () => {
      if (controller.signal.aborted) throw new Error('读取已取消')
      const res = await fetcher(`/api/servers/${encodeURIComponent(id)}/web/env`, { method: 'GET', credentials: 'same-origin', cache: 'no-store', signal: controller.signal })
      if (!res.ok) throw new Error('网站环境读取失败，不能判断是否已安装。')
      const data = await res.json()
      if (controller.signal.aborted) throw new Error('读取已取消')
      const object = (v) => v !== null && typeof v === 'object' && !Array.isArray(v)
      if (!object(data) || !Object.hasOwn(data, 'env')) throw new Error('网站环境响应格式不正确')
      if (data.control_status !== undefined && !['ready', 'not_ready', 'ssh_pending'].includes(data.control_status)) throw new Error('控制通道状态格式不正确')
      if (data.detect !== undefined) {
        const d = data.detect
        if (!object(d) || ['docker', 'native_nginx', 'conf_d_included'].some((k) => typeof d[k] !== 'boolean')) throw new Error('检测响应格式不正确')
        for (const [key, values] of [['docker_status', ['verified', 'unknown', 'not_checked']], ['native_status', ['verified', 'path_missing', 'unknown', 'not_checked']], ['config_status', ['include_verified', 'include_missing', 'file_missing', 'unknown', 'not_checked']]]) {
          if (d[key] !== undefined && !values.includes(d[key])) throw new Error('检测状态格式不正确')
        }
      }
      if (data.env !== null) {
        const e = data.env
        if (!object(e) || e.server_id !== id || !['docker', 'native'].includes(e.mode) || typeof e.base_dir !== 'string' || e.base_dir.length > 4096 || typeof e.nginx_version !== 'string' || e.nginx_version.length > 128 || !Number.isSafeInteger(e.created_at) || e.created_at < 0 || ['http_port', 'https_port'].some((k) => !Number.isInteger(e[k]) || e[k] < 1 || e[k] > 65535)) throw new Error('网站环境目标或字段不匹配')
      }
      if (data.detect?.native_version !== undefined && (typeof data.detect.native_version !== 'string' || !/^\d+\.\d+\.\d+$/.test(data.detect.native_version))) throw new Error('检测版本格式不正确')
      return data
    }
    return await Promise.race([work(), canceled])
  } finally { clearTimeout(timer); signal?.removeEventListener('abort', cancel) }
}
