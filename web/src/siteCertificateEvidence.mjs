export const CERT_OPERATION_WARNING = '有证书操作异常记录'
const DAY_MS = 86_400_000
// X.509 calendar fields do not represent years after 9999.
const MAX_X509_UNIX_SECONDS = 253_402_300_799

/** A stored inventory fact, never a connection, TLS, or deployment check. */
export function certificateEvidence(site, now = Date.now()) {
  const issuer = site?.cert_issuer
  const registration = issuer === '' ? 'none' :
    issuer === 'letsencrypt' || issuer === 'letsencrypt_dns01' || issuer === 'custom' ? 'recorded' : 'unknown'
  const source = issuer === 'letsencrypt' ? "Let's Encrypt" :
    issuer === 'letsencrypt_dns01' ? "Let's Encrypt (DNS-01)" :
    issuer === 'custom' ? '手动上传' : registration === 'none' ? '未记录' : '来源未识别'
  const operationWarning = typeof site?.cert_error === 'string' && site.cert_error.trim() !== ''
  const expiry = site?.cert_not_after
  const dateMs = typeof expiry === 'number' ? expiry * 1000 : NaN
  const dateMissing = expiry == null || expiry === 0
  if (registration !== 'recorded') return { registration, source, operationWarning, validity: 'unknown', dateMs: null }
  if (dateMissing) return { registration, source, operationWarning, validity: 'missing', dateMs: null }
  if (!Number.isSafeInteger(expiry) || expiry <= 0 || expiry > MAX_X509_UNIX_SECONDS || !Number.isSafeInteger(dateMs) ||
      !Number.isFinite(new Date(dateMs).getTime()) || !Number.isFinite(now)) {
    return { registration, source, operationWarning, validity: 'malformed', dateMs: null }
  }
  const remaining = dateMs - now
  const validity = remaining <= 0 ? 'expired' : remaining <= 30 * DAY_MS ? 'near' : 'dated'
  return { registration, source, operationWarning, validity, dateMs }
}

export function sameCertificateSelection(selected, row, epoch) {
  return Boolean(selected && row && selected.epoch === epoch && selected.site === row &&
    selected.site.id === row.id && selected.site.server_id === row.server_id)
}

export const CERT_ISSUE_CONFIRMED = '证书登记保存操作未返回错误，Nginx 配置检查和重载命令均已返回成功；未核验网站 HTTPS 或实际提供的证书。'
export const CERT_ISSUE_FAILED = '服务端报告操作未完成；部分变更可能已写入，未核验网站 HTTPS。'

/** Preserve the existing explicit write but never render its raw diagnostics or infer live TLS. */
export async function certificateIssueReceipt(run, serverId) {
  let done = null
  let ended = false
  let invalid = false
  const unknown = () => new Error('未确认申请结果。请重新查看网站登记记录；这里未验证 HTTPS。')
  try {
    await run((event) => {
      if (!event || ended) { invalid = true; return }
      if (event.type === 'log' && !done && event.server_id === serverId) return
      if (event.type === 'done' && !done && event.server_id === serverId && typeof event.ok === 'boolean') {
        done = { type: 'done', server_id: serverId, ok: event.ok, error: event.ok ? '' : CERT_ISSUE_FAILED }
      } else if (event.type === 'end' && done) {
        ended = true
      } else {
        invalid = true
      }
    })
  } catch {
    throw unknown()
  }
  if (invalid || !ended || !done) throw unknown()
  return done
}
