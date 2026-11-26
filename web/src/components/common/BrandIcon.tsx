interface Props {
  name: string
  category?: string
  size?: number
}

interface IconSpec {
  fg: string
  bg: string
  svg: (size: number) => React.ReactNode
}

function normalizeCategoryKey(category?: string): string {
  const c = (category ?? '').toLowerCase()
  if (!c) return 'default'
  if (c.includes('存储') || c.includes('协作') || c.includes('storage')) return 'cat_storage'
  if (c.includes('开发') || c.includes('dev')) return 'cat_devtools'
  if (c.includes('web') || c.includes('网关') || c.includes('代理')) return 'cat_web'
  if (c.includes('数据库') || c.includes('database')) return 'cat_database'
  if (c.includes('容器') || c.includes('运维') || c.includes('ops')) return 'cat_ops'
  if (c.includes('建站') || c.includes('博客') || c.includes('cms')) return 'cat_cms'
  if (c.includes('监控') || c.includes('观测') || c.includes('monitor')) return 'cat_monitor'
  if (c.includes('安全') || c.includes('效率') || c.includes('security')) return 'cat_security'
  if (c.includes('消息') || c.includes('队列') || c.includes('queue')) return 'cat_queue'
  if (c.includes('自动化') || c.includes('ai')) return 'cat_ai'
  return 'default'
}

function normalizeKey(name: string, category?: string): string {
  const n = name.toLowerCase()
  if (n.includes('mysql') || n.includes('mariadb')) return 'mysql'
  if (n.includes('postgres') || n.includes('pg')) return 'postgres'
  if (n.includes('redis')) return 'redis'
  if (n.includes('mongo')) return 'mongodb'
  if (n.includes('minio') || n.includes('s3')) return 'minio'
  if (n.includes('gitea') || n.includes('git')) return 'gitea'
  if (n.includes('uptime') || n.includes('kuma') || n.includes('monitor')) return 'uptime'
  if (n.includes('wordpress') || n.includes('wp')) return 'wordpress'
  if (n.includes('nginx') || n.includes('openresty')) return 'nginx'
  if (n.includes('php')) return 'php'
  if (n.includes('node') || n.includes('js')) return 'node'
  if (n.includes('python') || n.includes('py')) return 'python'
  if (n.includes('java') || n.includes('jdk') || n.includes('temurin')) return 'java'
  if (n.includes('docker') || n.includes('portainer')) return 'docker'
  return normalizeCategoryKey(category)
}

const SPECS: Record<string, IconSpec> = {
  mysql: {
    fg: 'var(--oh-telemetry)',
    bg: 'var(--oh-telemetry-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <ellipse cx="12" cy="6.5" rx="7.5" ry="3" stroke="currentColor" strokeWidth="1.8" />
        <path d="M4.5 6.5V17.5C4.5 19.16 7.86 20.5 12 20.5C16.14 20.5 19.5 19.16 19.5 17.5V6.5" stroke="currentColor" strokeWidth="1.8" />
        <path d="M4.5 12C4.5 13.66 7.86 15 12 15C16.14 15 19.5 13.66 19.5 12" stroke="currentColor" strokeWidth="1.6" />
      </svg>
    ),
  },
  postgres: {
    fg: 'var(--oh-brand)',
    bg: 'var(--oh-brand-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <path d="M12 3.5C7.5 3.5 5 6.3 5 10.2C5 13.8 7 15.6 9.5 16.5V20.5L12.5 18.8C16.6 18.4 19 15 19 10.2C19 6.3 16.5 3.5 12 3.5Z" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round" />
        <circle cx="9.5" cy="9.5" r="1.2" fill="currentColor" />
        <circle cx="14.5" cy="9.5" r="1.2" fill="currentColor" />
      </svg>
    ),
  },
  redis: {
    fg: 'var(--oh-err)',
    bg: 'var(--oh-err-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <path d="M12 4L20 8L12 12L4 8L12 4Z" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round" />
        <path d="M4 12.5L12 16.5L20 12.5" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
        <path d="M4 16.5L12 20.5L20 16.5" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    ),
  },
  mongodb: {
    fg: 'var(--oh-ok)',
    bg: 'var(--oh-ok-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <path
          d="M12 3.5C15.5 7 17.5 10.2 17.5 13.4C17.5 16.8 15.1 19 12 20.2C8.9 19 6.5 16.8 6.5 13.4C6.5 10.2 8.5 7 12 3.5Z"
          stroke="currentColor"
          strokeWidth="1.8"
          strokeLinejoin="round"
        />
        <path d="M12 8V21" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" />
      </svg>
    ),
  },
  minio: {
    fg: 'var(--oh-ok)',
    bg: 'var(--oh-ok-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <path d="M5 17V7L12 12L19 7V17" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" />
        <path d="M3.5 19.5H20.5" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
      </svg>
    ),
  },
  gitea: {
    fg: 'var(--oh-ok)',
    bg: 'var(--oh-ok-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <circle cx="7" cy="6.5" r="2.2" stroke="currentColor" strokeWidth="1.8" />
        <circle cx="17" cy="9.5" r="2.2" stroke="currentColor" strokeWidth="1.8" />
        <circle cx="7" cy="17.5" r="2.2" stroke="currentColor" strokeWidth="1.8" />
        <path d="M7 8.7V15.3M17 11.7C17 14.5 14 15.5 9.2 15.5" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
      </svg>
    ),
  },
  uptime: {
    fg: 'var(--oh-ee)',
    bg: 'var(--oh-ee-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <path d="M3 13H7L9.5 7L13.5 17L16 11.5L17.5 13H21" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    ),
  },
  wordpress: {
    fg: 'var(--oh-brand)',
    bg: 'var(--oh-brand-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <circle cx="12" cy="12" r="8.5" stroke="currentColor" strokeWidth="1.8" />
        <path d="M6.8 8.8L10 17.5L12.4 11L14.8 17.5L17.5 9" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    ),
  },
  nginx: {
    fg: 'var(--oh-ok)',
    bg: 'var(--oh-ok-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <path d="M12 3.2L19.8 7.7V16.3L12 20.8L4.2 16.3V7.7L12 3.2Z" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round" />
        <path d="M9 15.5V8.5L15 15.5V8.5" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    ),
  },
  php: {
    fg: 'var(--oh-ee)',
    bg: 'var(--oh-ee-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <ellipse cx="12" cy="12" rx="9" ry="5.8" stroke="currentColor" strokeWidth="1.8" />
        <path d="M8.5 14V10H10.5C11.3 10 11.8 10.5 11.8 11.2C11.8 11.9 11.3 12.4 10.5 12.4H8.5M14.2 14V10H16.2C17 10 17.5 10.5 17.5 11.2C17.5 11.9 17 12.4 16.2 12.4H14.2" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    ),
  },
  node: {
    fg: 'var(--oh-ok)',
    bg: 'var(--oh-ok-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <path d="M12 3L19.8 7.5V16.5L12 21L4.2 16.5V7.5L12 3Z" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round" />
        <path d="M9.5 15V9.2L14.5 14.8V9" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    ),
  },
  python: {
    fg: 'var(--oh-warn)',
    bg: 'var(--oh-warn-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <path d="M12 4.5C9.2 4.5 8 5.6 8 7.5V10H14.5C16.4 10 17.5 11 17.5 12.8V14.5" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
        <path d="M12 19.5C14.8 19.5 16 18.4 16 16.5V14H9.5C7.6 14 6.5 13 6.5 11.2V9.5" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
        <circle cx="10.2" cy="7.2" r="1" fill="currentColor" />
        <circle cx="13.8" cy="16.8" r="1" fill="currentColor" />
      </svg>
    ),
  },
  java: {
    fg: 'var(--oh-err)',
    bg: 'var(--oh-err-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <path d="M6 10.5H16V14.5C16 16.7 14.2 18.5 12 18.5H10C7.8 18.5 6 16.7 6 14.5V10.5Z" stroke="currentColor" strokeWidth="1.8" />
        <path d="M16 11.5H17.8C18.9 11.5 19.5 12.2 19.5 13.2C19.5 14.2 18.9 15 17.8 15H16" stroke="currentColor" strokeWidth="1.7" />
        <path d="M9.5 7.5C9.5 6.2 11 6.2 11 5M13 7.5C13 6.2 14.5 6.2 14.5 5" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
      </svg>
    ),
  },
  docker: {
    fg: 'var(--oh-telemetry)',
    bg: 'var(--oh-telemetry-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <rect x="5" y="9" width="3.5" height="3.5" rx="0.6" stroke="currentColor" strokeWidth="1.6" />
        <rect x="9.8" y="9" width="3.5" height="3.5" rx="0.6" stroke="currentColor" strokeWidth="1.6" />
        <rect x="9.8" y="4.5" width="3.5" height="3.5" rx="0.6" stroke="currentColor" strokeWidth="1.6" />
        <rect x="14.5" y="9" width="3.5" height="3.5" rx="0.6" stroke="currentColor" strokeWidth="1.6" />
        <path d="M3.5 14.2H20.5C19.8 17.5 16.9 19.5 12 19.5C7.1 19.5 4.2 17.5 3.5 14.2Z" stroke="currentColor" strokeWidth="1.7" />
      </svg>
    ),
  },
  cat_storage: {
    fg: 'var(--oh-warn)',
    bg: 'var(--oh-warn-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <path d="M3.5 7.5C3.5 6.4 4.4 5.5 5.5 5.5H9.6L11.4 7.5H18.5C19.6 7.5 20.5 8.4 20.5 9.5V17C20.5 18.1 19.6 19 18.5 19H5.5C4.4 19 3.5 18.1 3.5 17V7.5Z" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round" />
      </svg>
    ),
  },
  cat_devtools: {
    fg: 'var(--oh-telemetry)',
    bg: 'var(--oh-telemetry-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <path d="M8.5 8L4.5 12L8.5 16M15.5 8L19.5 12L15.5 16M13.5 6L10.5 18" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    ),
  },
  cat_web: {
    fg: 'var(--oh-ok)',
    bg: 'var(--oh-ok-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <circle cx="12" cy="12" r="8.5" stroke="currentColor" strokeWidth="1.8" />
        <path d="M3.8 12H20.2M12 3.5C14.5 6.2 15.8 9 15.8 12C15.8 15 14.5 17.8 12 20.5C9.5 17.8 8.2 15 8.2 12C8.2 9 9.5 6.2 12 3.5Z" stroke="currentColor" strokeWidth="1.6" />
      </svg>
    ),
  },
  cat_database: {
    fg: 'var(--oh-brand)',
    bg: 'var(--oh-brand-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <ellipse cx="12" cy="6.5" rx="7.5" ry="3" stroke="currentColor" strokeWidth="1.8" />
        <path d="M4.5 6.5V17.5C4.5 19.16 7.86 20.5 12 20.5C16.14 20.5 19.5 19.16 19.5 17.5V6.5" stroke="currentColor" strokeWidth="1.8" />
        <path d="M4.5 12C4.5 13.66 7.86 15 12 15C16.14 15 19.5 13.66 19.5 12" stroke="currentColor" strokeWidth="1.6" />
      </svg>
    ),
  },
  cat_ops: {
    fg: 'var(--oh-telemetry)',
    bg: 'var(--oh-telemetry-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <rect x="4" y="4.5" width="16" height="5.5" rx="1.5" stroke="currentColor" strokeWidth="1.8" />
        <rect x="4" y="14" width="16" height="5.5" rx="1.5" stroke="currentColor" strokeWidth="1.8" />
        <circle cx="8" cy="7.2" r="1" fill="currentColor" />
        <circle cx="8" cy="16.7" r="1" fill="currentColor" />
      </svg>
    ),
  },
  cat_cms: {
    fg: 'var(--oh-ee)',
    bg: 'var(--oh-ee-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <rect x="4.5" y="4" width="15" height="16" rx="2" stroke="currentColor" strokeWidth="1.8" />
        <path d="M8 9H16M8 13H16M8 16.5H12.5" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" />
      </svg>
    ),
  },
  cat_monitor: {
    fg: 'var(--oh-ok)',
    bg: 'var(--oh-ok-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <path d="M3 13H7L9.5 7L13.5 17L16 11.5L17.5 13H21" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    ),
  },
  cat_security: {
    fg: 'var(--oh-err)',
    bg: 'var(--oh-err-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <path d="M12 3.5L19 6.5V11.8C19 16.1 16 19.3 12 20.5C8 19.3 5 16.1 5 11.8V6.5L12 3.5Z" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round" />
        <path d="M9.2 12.2L11.2 14.2L15 10.2" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    ),
  },
  cat_queue: {
    fg: 'var(--oh-warn)',
    bg: 'var(--oh-warn-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <path d="M4.5 7.5H16.5M14 5L17 7.5L14 10" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
        <path d="M19.5 16.5H7.5M10 14L7 16.5L10 19" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    ),
  },
  cat_ai: {
    fg: 'var(--oh-ee)',
    bg: 'var(--oh-ee-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <path d="M12 3.5L14.2 9.8L20.5 12L14.2 14.2L12 20.5L9.8 14.2L3.5 12L9.8 9.8L12 3.5Z" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round" />
      </svg>
    ),
  },
  default: {
    fg: 'var(--oh-brand)',
    bg: 'var(--oh-brand-soft)',
    svg: (s) => (
      <svg width={s} height={s} viewBox="0 0 24 24" fill="none">
        <path d="M12 3.5L19.5 7.8V16.2L12 20.5L4.5 16.2V7.8L12 3.5Z" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round" />
        <path d="M12 12L19.5 7.8M12 12V20.5M12 12L4.5 7.8" stroke="currentColor" strokeWidth="1.5" />
      </svg>
    ),
  },
}

/** 30x30 (default) rounded-8px soft-tinted SVG brand icon for App Store & Runtimes. */
export default function BrandIcon({ name, category, size = 30 }: Props) {
  const key = normalizeKey(name, category)
  const spec = SPECS[key] ?? SPECS.default
  const glyph = Math.round(size * 0.6)

  return (
    <span
      style={{
        width: size,
        height: size,
        borderRadius: 8,
        background: spec.bg,
        color: spec.fg,
        display: 'inline-flex',
        alignItems: 'center',
        justifyContent: 'center',
        flexShrink: 0,
      }}
      aria-hidden="true"
    >
      {spec.svg(glyph)}
    </span>
  )
}
