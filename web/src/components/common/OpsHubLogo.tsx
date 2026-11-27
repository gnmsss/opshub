import { useId, useMemo } from 'react'

import { sanitizeLogoSvg } from '../../utils/whitelabel'
import { editionBadge } from '../../editionBadge.mjs'

interface Props {
  collapsed?: boolean
  size?: number
  edition?: 'ce' | 'ee'
  buildEdition?: 'ce' | 'ee'
  showEdition?: boolean
  hideBadge?: boolean
  wordmarkColor?: string
  brandName?: string
  logoSvg?: string
  onDarkSurface?: boolean
}

export default function OpsHubLogo({
  collapsed = false,
  size = 28,
  edition = 'ce',
  buildEdition,
  showEdition = true,
  hideBadge = false,
  wordmarkColor = 'var(--oh-sidebar-text-active)',
  brandName = 'OpsHub',
  logoSvg,
  onDarkSurface = true,
}: Props) {
  const gradId = useId()
  const isEE = edition === 'ee'
  const badge = editionBadge(edition, buildEdition)
  const unlicensedColor = onDarkSurface ? 'var(--oh-sidebar-warn)' : 'var(--oh-warn)'
  const safeCustomSvg = useMemo(() => sanitizeLogoSvg(logoSvg), [logoSvg])
  const shouldShowEdition = showEdition && !hideBadge

  return (
    <div
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 9,
        minWidth: 0,
        maxWidth: '100%',
        userSelect: 'none',
      }}
    >
      {safeCustomSvg ? (
        <span
          style={{
            width: size,
            height: size,
            display: 'inline-flex',
            alignItems: 'center',
            justifyContent: 'center',
            flexShrink: 0,
            overflow: 'hidden',
            borderRadius: 8,
          }}
          aria-label={brandName}
          dangerouslySetInnerHTML={{ __html: safeCustomSvg }}
        />
      ) : (
        <svg
          width={size}
          height={size}
          viewBox="0 0 40 40"
          fill="none"
          xmlns="http://www.w3.org/2000/svg"
          style={{ flexShrink: 0 }}
          aria-label={brandName}
        >
          <defs>
            <linearGradient id={gradId} x1="4" y1="4" x2="36" y2="36" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#2563EB" />
              <stop offset="100%" stopColor="#06B6D4" />
            </linearGradient>
          </defs>
          <rect x="1.5" y="1.5" width="37" height="37" rx="10" fill={`url(#${gradId})`} />
          <path
            d="M20 7.5L30.5 13.6V26.4L20 32.5L9.5 26.4V13.6L20 7.5Z"
            stroke="#FFFFFF"
            strokeOpacity="0.9"
            strokeWidth={size <= 20 ? 3.2 : 2}
            strokeLinejoin="round"
          />
          <path
            d="M20 13.5V20M20 20L25.6 23.3M20 20L14.4 23.3"
            stroke="#FFFFFF"
            strokeWidth="2"
            strokeLinecap="round"
          />
          <circle cx="20" cy="20" r="3.2" fill="#FFFFFF" />
          {size > 20 && (
            <>
              <circle cx="20" cy="12" r="2.1" fill="#BAE6FD" />
              <circle cx="27" cy="24.2" r="2.1" fill="#BAE6FD" />
              <circle cx="13" cy="24.2" r="2.1" fill="#BAE6FD" />
            </>
          )}
        </svg>
      )}

      {!collapsed && (
        <div style={{ display: 'inline-flex', alignItems: 'center', gap: 7, minWidth: 0, flex: 1 }}>
          <span
            title={brandName}
            style={{
              color: wordmarkColor,
              fontSize: Math.max(15, Math.round(size * 0.57)),
              fontWeight: 800,
              letterSpacing: '-0.03em',
              lineHeight: 1.15,
              minWidth: 0,
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              whiteSpace: 'nowrap',
            }}
          >
            {brandName === 'OpsHub' ? (
              <>
                Ops
                <span style={{ fontWeight: 500, opacity: 0.74 }}>Hub</span>
              </>
            ) : (
              brandName
            )}
          </span>
          {shouldShowEdition && (
            <span
              title={badge.hint}
              style={{
                flexShrink: 0,
                fontSize: 10,
                fontWeight: 800,
                letterSpacing: '0.04em',
                padding: '2px 6px',
                borderRadius: 999,
                lineHeight: 1.2,
                whiteSpace: 'nowrap',
                background: badge.unlicensed ? 'var(--oh-warn-soft)' : isEE
                  ? 'var(--oh-ee-pill-bg)'
                  : 'var(--oh-ok-soft)',
                color: badge.unlicensed ? unlicensedColor : isEE
                  ? onDarkSurface
                    ? 'var(--oh-sidebar-ee)'
                    : 'var(--oh-ee)'
                  : onDarkSurface
                    ? 'var(--oh-sidebar-ok)'
                    : 'var(--oh-ok)',
                border: `1px solid ${badge.unlicensed ? unlicensedColor : isEE ? 'var(--oh-ee-border)' : onDarkSurface ? 'var(--oh-sidebar-ok)' : 'var(--oh-ok)'}`,
              }}
            >
              {badge.label}
            </span>
          )}
        </div>
      )}
    </div>
  )
}
