import { validNativePath } from './nativeSetupPaths.mjs'
// Display evidence only; false legacy flags never prove software absence.
export function detectionState(raw) {
  const d = raw ?? {}
  const docker = ['verified', 'unknown', 'not_checked'].includes(d.docker_status) ? d.docker_status : 'not_checked'
  const native = ['verified', 'path_missing', 'unknown', 'not_checked'].includes(d.native_status) ? d.native_status : 'not_checked'
  const config = ['include_verified', 'include_missing', 'file_missing', 'unknown', 'not_checked'].includes(d.config_status) ? d.config_status : 'not_checked'
  const dockerReady = docker === 'verified' && d.docker === true
  const nativeReady = native === 'verified' && d.native_nginx === true && config === 'include_verified' && d.conf_d_included === true
  const denied = Array.isArray(d.native_candidates) ? d.native_candidates.filter((v) => v?.status === 'permission_denied').map((v) => v.path) : []
  const nativeText = denied.length && native !== 'verified'
    ? `以下路径执行被拒绝，请核对 Agent 用户权限：${denied.join('、')}。`
    : native === 'path_missing'
    ? 'Agent 的 PATH 与常见安装路径未找到 nginx；可手动指定路径，不代表整台机器未安装。'
    : native === 'verified' && d.native_nginx === true
      ? '已确认本机 Nginx 命令可执行。'
      : native === 'unknown' ? 'Nginx 检测结果未知，可能存在权限、通信或执行错误。' : 'Nginx 待检测。'
  const configText = config === 'include_verified' && d.conf_d_included === true
    ? '主配置中已发现站点目录 include 指令；仍需后端配置校验。'
    : config === 'include_missing' ? '完整读取的主配置未匹配到站点目录 include 指令，请核对手动填写的目录。'
      : config === 'file_missing' ? '候选 Nginx 主配置路径未找到；不代表 Nginx 未安装。'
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
      if (data.server_id !== undefined && data.server_id !== id) throw new Error('网站环境响应主机不匹配')
      if (data.control_status !== undefined && !['ready', 'not_ready', 'ssh_pending'].includes(data.control_status)) throw new Error('控制通道状态格式不正确')
      if (data.detect !== undefined) {
        const d = data.detect
        if (!object(d) || ['docker', 'native_nginx', 'conf_d_included'].some((k) => typeof d[k] !== 'boolean')) throw new Error('检测响应格式不正确')
        for (const [key, values] of [['docker_status', ['verified', 'unknown', 'not_checked']], ['native_status', ['verified', 'path_missing', 'unknown', 'not_checked']], ['config_status', ['include_verified', 'include_missing', 'file_missing', 'unknown', 'not_checked']]]) {
          if (d[key] !== undefined && !values.includes(d[key])) throw new Error('检测状态格式不正确')
        }
        for (const key of ['native_nginx_bin', 'native_nginx_conf', 'native_conf_dir']) {
          if (d[key] !== undefined && !validNativePath(d[key])) throw new Error('检测路径格式不正确')
        }
        for (const key of ['native_candidates', 'config_candidates']) {
          if (d[key] !== undefined && (!Array.isArray(d[key]) || d[key].length > 32 || d[key].some((v) => !object(v) || typeof v.path !== 'string' || v.path.length > 4096 || !['verified', 'missing', 'permission_denied', 'unknown'].includes(v.status)))) throw new Error('候选路径格式不正确')
        }
        if (d.external_containers_status !== undefined && !['verified', 'unknown', 'not_checked'].includes(d.external_containers_status)) throw new Error('容器检测状态格式不正确')
        if (d.external_web_containers !== undefined) {
          if (!Array.isArray(d.external_web_containers) || d.external_web_containers.length > 10000) throw new Error('外部容器列表格式不正确')
          for (const v of d.external_web_containers) {
            if (!object(v) || typeof v.name !== 'string' || v.name.length > 1024 || typeof v.image !== 'string' || v.image.length > 4096 || typeof v.uses_web_ports !== 'boolean' || v.network_mode !== undefined && typeof v.network_mode !== 'string') throw new Error('外部容器格式不正确')
            if (v.ports !== null && (!Array.isArray(v.ports) || v.ports.some((p) => !object(p) || !Number.isInteger(p.private_port) || p.private_port < 1 || p.private_port > 65535 || p.public_port !== undefined && (!Number.isInteger(p.public_port) || p.public_port < 0 || p.public_port > 65535) || typeof p.type !== 'string'))) throw new Error('容器端口格式不正确')
          }
        }
      }
      if (data.env !== null) {
        const e = data.env
        if (!object(e) || e.server_id !== id || !['docker', 'native'].includes(e.mode) || typeof e.base_dir !== 'string' || e.base_dir.length > 4096 || typeof e.nginx_version !== 'string' || e.nginx_version.length > 128 || !Number.isSafeInteger(e.created_at) || e.created_at < 0 || ['http_port', 'https_port'].some((k) => !Number.isInteger(e[k]) || e[k] < 1 || e[k] > 65535)) throw new Error('网站环境目标或字段不匹配')
        for (const key of ['nginx_bin', 'nginx_conf_dir']) { if (e[key] !== undefined && e[key] !== '' && !validNativePath(e[key])) throw new Error('已保存 Nginx 路径格式不正确') }
      }
      if (data.detect?.native_version !== undefined && (typeof data.detect.native_version !== 'string' || !/^\d+\.\d+\.\d+(?:\.\d+)?$/.test(data.detect.native_version))) throw new Error('检测版本格式不正确')
      return data
    }
    return await Promise.race([work(), canceled])
  } finally { clearTimeout(timer); signal?.removeEventListener('abort', cancel) }
}
