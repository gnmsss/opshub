const sources = new Set(['nic', 'imds', 'peer', 'manual'])

export function parseDisplayIP(value) {
  if (typeof value !== 'string' || !value || value.trim() !== value || value.includes('%')) return null
  let ip = value
  if (ip.includes(':')) {
    if (!/^[0-9a-f:.]+$/i.test(ip)) return null
    try { ip = new URL(`http://[${ip}]/`).hostname.slice(1, -1) } catch { return null }
    const mapped = /^::ffff:([0-9a-f]+):([0-9a-f]+)$/.exec(ip)
    if (mapped) {
      const a = parseInt(mapped[1], 16), b = parseInt(mapped[2], 16)
      return parseDisplayIP(`${a >> 8}.${a & 255}.${b >> 8}.${b & 255}`)
    }
    if (ip === '::' || ip === '::1' || /^(fe[89ab]|ff)/i.test(ip)) return null
    const [first, second = ''] = ip.split(':')
    const b = parseInt(second, 16) || 0
    const special = ip.startsWith('2001:db8:') || (first === '2001' && b < 0x200) ||
      first === '2002' || (first === '3fff' && b < 0x1000)
    return { ip, family: 6, public: /^[23][0-9a-f]{3}:/.test(ip) && !special, private: /^(fc|fd)/.test(ip) }
  }
  if (!/^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(ip)) return null
  const [a, b, c, d] = ip.split('.').map(Number)
  if ([a, b, c, d].some(n => n > 255) || a === 0 || a === 127 || a >= 224 || (a === 169 && b === 254)) return null
  const privateIP = a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127)
  const special = (a === 192 && (b === 0 && (c === 0 || c === 2) || b === 31 && c === 196 ||
    b === 52 && c === 193 || b === 88 && c === 99 || b === 175 && c === 48)) ||
    (a === 198 && (b === 18 || b === 19 || b === 51 && c === 100)) || (a === 203 && b === 0 && c === 113)
  return { ip, family: 4, public: !privateIP && !special, private: privateIP }
}

function addresses(values, kind) {
  return [...new Map((values ?? []).map(parseDisplayIP).filter(ip => ip?.[kind]).map(ip => [ip.ip, ip])).values()]
    .sort((a, b) => a.family - b.family || a.ip.localeCompare(b.ip, 'en', { numeric: true }))
    .map(ip => ip.ip)
}

export function resolveServerDisplayIPs(server) {
  const host = server?.host ?? {}
  const primary = parseDisplayIP(server?.public_ip)
  const publicIPSource = primary?.public && sources.has(server?.public_ip_source) ? server.public_ip_source : null
  const publicIP = publicIPSource ? primary.ip : null
  const publicIPs = publicIP ? [publicIP] : []
  const reportedLAN = parseDisplayIP(server?.lan_ip)
  const local = addresses(host.ip_addrs, 'private')
  const lanRank = (ip) => ip.includes(':') ? 2 : ip.startsWith('100.') ? 1 : 0
  local.sort((a, b) => lanRank(a) - lanRank(b))
  const privateIP = reportedLAN?.private ? reportedLAN.ip : server?.lan_ip == null ? local[0] ?? null : null
  const privateIPs = privateIP ? [...new Set([privateIP, ...local])] : []
  const known = (server?.capabilities ?? host.capabilities)?.includes('ip_discovery_v1')
  return {
    publicIP, publicIPs, publicIPSource, publicIPStatus: publicIP ? 'observed' : known ? 'none' : 'unknown',
    privateIP, privateIPs, all: [...publicIPs, ...privateIPs],
  }
}

export function serverAddressText(server) {
  const { publicIP, privateIP } = resolveServerDisplayIPs(server)
  return `公网 ${publicIP ?? '-'} · 内网 ${privateIP ?? '-'}`
}

export function publicAddressHint(ips) {
  if (ips.publicIPStatus === 'none') return '未发现公网 IP'
  if (!ips.publicIP) return '待新版 Agent 上报或暂不可用'
  const names = { nic: '宿主机网卡', imds: '云实例元数据', peer: '连接来源 IP（旧版 Agent 观测）', manual: '手动设置' }
  return names[ips.publicIPSource]
}
