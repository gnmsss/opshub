import { Tooltip } from 'antd'

import { formatQuotaLimit, isUnlimitedLimit, type SystemCapabilities } from '../../services/capabilities'

interface Props {
  capabilities: SystemCapabilities
  collapsed?: boolean
  onClick: () => void
}

/** Compact sidebar footer quota meter (slim bars expanded; ring badge collapsed). */
export default function QuotaMeter({ capabilities, collapsed = false, onClick }: Props) {
  const isEE = capabilities.edition === 'ee'
  const hosts = capabilities.quotas.managed_hosts
  const seats = capabilities.quotas.admin_seats
  const hostsUnlimited = isUnlimitedLimit(hosts.limit)
  const seatsUnlimited = isUnlimitedLimit(seats.limit)
  const hostsFull = !hosts.can_add
  const seatsFull = !seats.can_add

  const hostPct = hostsUnlimited
    ? 20
    : hosts.limit > 0
      ? Math.min(100, Math.round((hosts.used / hosts.limit) * 100))
      : 100
  const seatPct = seatsUnlimited
    ? 15
    : seats.limit > 0
      ? Math.min(100, Math.round((seats.used / seats.limit) * 100))
      : 100

  if (collapsed) {
    const label = isEE && hostsUnlimited ? 'EE' : `${hosts.used}/${hostsUnlimited ? '∞' : hosts.limit}`
    const tip = `${isEE ? 'EE 企业版' : 'CE 社区版'} · 主机 ${hosts.used}/${formatQuotaLimit(hosts.limit)} · 席位 ${seats.used}/${formatQuotaLimit(seats.limit)}（点击管理授权）`
    const radius = 15
    const circumference = 2 * Math.PI * radius
    const ringPct = isEE && hostsUnlimited ? 100 : Math.max(8, hostPct)
    const dashOffset = circumference * (1 - ringPct / 100)
    const ringColor = isEE
      ? 'var(--oh-sidebar-ee)'
      : hostsFull || hosts.exceeded
        ? 'var(--oh-sidebar-warn)'
        : 'var(--oh-sidebar-brand)'
    return (
      <Tooltip title={tip} placement="right">
        <button
          type="button"
          onClick={onClick}
          className="oh-tabular"
          aria-label={tip}
          style={{
            width: 36,
            height: 36,
            margin: '0 auto',
            padding: 0,
            borderRadius: '50%',
            cursor: 'pointer',
            position: 'relative',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            background: isEE ? 'var(--oh-ee-soft)' : 'var(--oh-sidebar-card-bg-strong)',
            border: 'none',
            color: isEE ? 'var(--oh-sidebar-ee)' : hostsFull ? 'var(--oh-sidebar-warn)' : 'var(--oh-sidebar-text-active)',
          }}
        >
          <svg width="36" height="36" viewBox="0 0 36 36" aria-hidden="true" style={{ position: 'absolute', inset: 0 }}>
            <circle cx="18" cy="18" r={radius} fill="none" stroke="var(--oh-sidebar-track)" strokeWidth="2.5" />
            <circle
              cx="18"
              cy="18"
              r={radius}
              fill="none"
              stroke={ringColor}
              strokeWidth="2.5"
              strokeLinecap="round"
              strokeDasharray={circumference.toFixed(1)}
              strokeDashoffset={dashOffset.toFixed(1)}
              transform="rotate(-90 18 18)"
            />
          </svg>
          <span style={{ position: 'relative', fontSize: 9.5, fontWeight: 800, lineHeight: 1 }}>{label}</span>
        </button>
      </Tooltip>
    )
  }

  return (
    <button
      type="button"
      onClick={onClick}
      style={{
        width: '100%',
        textAlign: 'left',
        borderRadius: 9,
        padding: '9px 11px',
        cursor: 'pointer',
        background: isEE ? 'var(--oh-ee-soft)' : 'var(--oh-sidebar-card-bg)',
        border: `1px solid ${isEE ? 'var(--oh-ee-border)' : 'var(--oh-sidebar-border)'}`,
        transition: 'border-color 0.15s ease',
      }}
    >
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          fontSize: 11,
          color: 'var(--oh-sidebar-text)',
          marginBottom: 4,
        }}
      >
        <span>主机额度</span>
        <strong className="oh-tabular" style={{ color: 'var(--oh-sidebar-text-active)' }}>
          {hosts.used} / {formatQuotaLimit(hosts.limit)}
        </strong>
      </div>
      <div
        style={{
          height: 4,
          borderRadius: 999,
          background: 'var(--oh-sidebar-track)',
          overflow: 'hidden',
          marginBottom: 7,
        }}
      >
        <div
          style={{
            width: `${hostPct}%`,
            height: '100%',
            borderRadius: 999,
            background: isEE ? 'var(--oh-sidebar-ee)' : hostsFull ? 'var(--oh-sidebar-warn)' : 'var(--oh-sidebar-brand)',
            transition: 'width 0.25s ease',
          }}
        />
      </div>

      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          fontSize: 11,
          color: 'var(--oh-sidebar-text)',
          marginBottom: 4,
        }}
      >
        <span>管理席位</span>
        <strong className="oh-tabular" style={{ color: 'var(--oh-sidebar-text-active)' }}>
          {seats.used} / {formatQuotaLimit(seats.limit)}
        </strong>
      </div>
      <div
        style={{
          height: 4,
          borderRadius: 999,
          background: 'var(--oh-sidebar-track)',
          overflow: 'hidden',
          marginBottom: 6,
        }}
      >
        <div
          style={{
            width: `${seatPct}%`,
            height: '100%',
            borderRadius: 999,
            background: isEE ? 'var(--oh-sidebar-ee)' : seatsFull ? 'var(--oh-sidebar-warn)' : 'var(--oh-sidebar-ok)',
            transition: 'width 0.25s ease',
          }}
        />
      </div>

      <div
        style={{
          fontSize: 10.5,
          fontWeight: 600,
          color: isEE
            ? 'var(--oh-sidebar-ee)'
            : hostsFull || hosts.exceeded
              ? 'var(--oh-sidebar-warn)'
              : 'var(--oh-sidebar-brand)',
        }}
      >
        {isEE
          ? capabilities.license.status === 'grace'
            ? 'EE 宽限期 · 请尽快续期 →'
            : '✦ EE 授权有效 · 管理许可 →'
          : hosts.exceeded
            ? '超出免费额度 · 存量不受限 →'
            : hostsFull
              ? 'CE 主机已满 · 存量不受限 →'
              : 'CE 单人版 · 授权与配额 →'}
      </div>
    </button>
  )
}
