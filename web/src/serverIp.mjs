// Only host NIC addresses (filtered by the Agent) and observed public connection
// sources belong here. A source address is not evidence of an exclusively owned EIP.
export function parseDisplayIP(value) {
  if (typeof value !== 'string' || !value || value.trim() !== value || value.includes('%')) return null
  let ip = value
  if (ip.includes(':')) {
    try { ip = new URL(`http://[${ip}]/`).hostname.slice(1, -1) } catch { return null }
    const mapped = /^::ffff:([0-9a-f]+):([0-9a-f]+)$/.exec(ip)
    if (mapped) {
      const a = parseInt(mapped[1], 16), b = parseInt(mapped[2], 16)
      return parseDisplayIP(`${a >> 8}.${a & 255}.${b >> 8}.${b & 255}`)
    }
    if (ip === '::' || ip === '::1' || /^(fe[89ab]|ff)/i.test(ip)) return null
    const publicIP = /^[23][0-9a-f]{3}:/.test(ip) && !ip.startsWith('2001:db8:')
    return { ip, family: 6, public: publicIP }
  }
  if (!/^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(ip)) return null
  const [a, b, c, d] = ip.split('.').map(Number)
  if ([a, b, c, d].some(n => n > 255) || a === 0 || a === 127 || a >= 224 || (a === 169 && b === 254)) return null
  const privateIP = a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
  const reserved = (a === 100 && b >= 64 && b <= 127) || (a === 192 && b === 0) ||
    (a === 192 && b === 88 && c === 99) || (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
    (a === 203 && b === 0 && c === 113)
  return { ip, family: 4, public: !privateIP && !reserved }
}

export function resolveServerDisplayIPs(server) {
  const host = [...new Map((server?.host?.ip_addrs ?? []).map(parseDisplayIP).filter(Boolean).map(ip => [ip.ip, ip])).values()]
    .sort((a, b) => a.family - b.family || a.ip.localeCompare(b.ip, 'en', { numeric: true }))
  const source = parseDisplayIP(server?.remote_addr)
  const publicIPs = [...new Set([...(source?.public ? [source.ip] : []), ...host.filter(ip => ip.public).map(ip => ip.ip)])]
  const privateIPs = host.filter(ip => !ip.public).map(ip => ip.ip)
  const all = [...new Set([...publicIPs, ...privateIPs])]
  return { primary: all[0] ?? '', secondary: all.slice(1), publicIPs, privateIPs, all,
    primaryKind: publicIPs.length ? 'public' : privateIPs.length ? 'private' : 'unknown' }
}
