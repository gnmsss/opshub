export const metricStateLabels = { valid: '有效采样', unavailable: '采集不可用', unknown: '有效性未知', stale: '采样已陈旧' }
export function metricValue(sample, kind, { history = false, now = Date.now(), staleAfterMs = history ? null : 30000 } = {}) {
  const empty = (state) => ({ state, percent: null, used: null, total: null })
  if (!sample || typeof sample !== 'object') return empty('unknown')
  const status = sample[{cpu:'cpu_status',memory:'memory_status',disk:'disk_status'}[kind]]
  if (status !== 'valid') return empty(status === 'unavailable' ? 'unavailable' : 'unknown')
  if (!Number.isSafeInteger(sample[history ? 'ts' : 'at'])) return empty('unknown')
  const at = history ? sample.ts * 1000 : sample.at
  if (!Number.isFinite(at) || at <= 0 || at > now + 5000) return empty('unknown')
  if (staleAfterMs !== null && now - at > staleAfterMs) return empty('stale')
  if (kind === 'cpu') {
    const n = sample[history ? 'cpu' : 'cpu_percent']
    return typeof n === 'number' && Number.isFinite(n) && n >= 0 && n <= 100 ? {state:'valid',percent:n,used:null,total:null} : empty('unavailable')
  }
  const prefix = kind === 'memory' ? 'mem' : 'disk'
  const used = sample[`${prefix}_used`], total = sample[`${prefix}_total`]
  if (![used,total].every((n) => typeof n === 'number' && Number.isFinite(n) && n >= 0 && n <= Number.MAX_SAFE_INTEGER) || total <= 0 || used > total) return empty('unavailable')
  return {state:'valid',percent:used/total*100,used,total}
}
export function networkMetricValue(sample, { history = false, now = Date.now(), staleAfterMs = history ? null : 30000 } = {}) {
  const empty = (state) => ({ state, rx: null, tx: null })
  if (!sample || typeof sample !== 'object') return empty('unknown')
  if (sample.network_status !== 'valid') return empty(sample.network_status === 'unavailable' ? 'unavailable' : 'unknown')
  const stamp = sample[history ? 'ts' : 'at']
  if (!Number.isSafeInteger(stamp)) return empty('unknown')
  const at = history ? stamp * 1000 : stamp
  if (!Number.isSafeInteger(at) || at <= 0 || at > now + 5000) return empty('unknown')
  if (staleAfterMs !== null && now - at > staleAfterMs) return empty('stale')
  const rx = sample.net_rx_rate, tx = sample.net_tx_rate
  if (![rx, tx].every(n => typeof n === 'number' && Number.isFinite(n) && n >= 0 && n <= Number.MAX_SAFE_INTEGER)) return empty('unavailable')
  return { state: 'valid', rx, tx }
}
async function readJSON(path, signal, fetcher, timeoutMs) {
  const controller = new AbortController()
  let rejectCancel
  const canceled = new Promise((_,reject)=>{rejectCancel=reject})
  const cancel = ()=>{controller.abort();rejectCancel(new Error('历史指标读取已取消或超时'))}
  signal?.addEventListener('abort',cancel,{once:true})
  const timer=setTimeout(cancel,timeoutMs)
  if(signal?.aborted) cancel()
  try {
    const work=async()=>{
      if(controller.signal.aborted) throw new Error('已取消')
      const r=await fetcher(path,{method:'GET',credentials:'same-origin',cache:'no-store',signal:controller.signal})
      if(!r.ok) throw new Error('历史指标读取失败')
      const d=await r.json()
      if(controller.signal.aborted) throw new Error('已取消')
      return d
    }
    return await Promise.race([work(),canceled])
  } finally {clearTimeout(timer);signal?.removeEventListener('abort',cancel)}
}
export async function readMetricHistory(id,range,signal,fetcher=globalThis.fetch,timeoutMs=15000) {
  const d=await readJSON(`/api/servers/${encodeURIComponent(id)}/metrics?range=${encodeURIComponent(range)}`,signal,fetcher,timeoutMs)
  if(!d || !Number.isSafeInteger(d.bucket) || d.bucket<=0 || !Array.isArray(d.points) || d.points.length>10000) throw new Error('历史指标响应无效')
  let last=0
  for(const p of d.points) { if(!p || !Number.isSafeInteger(p.ts) || p.ts<=last) throw new Error('历史时间序列无效');last=p.ts }
  return d
}
export async function readAgentMetricServers(signal,fetcher=globalThis.fetch,timeoutMs=15000) {
  const list=await readJSON('/api/servers',signal,fetcher,timeoutMs)
  if(!Array.isArray(list)||list.some(s=>!s||!['agent','ssh'].includes(s.mode))) throw new Error('服务器列表无法核验')
  return list.filter(s=>s.mode==='agent')
}
