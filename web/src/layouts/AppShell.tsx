import { resolveServerDisplayIPs, serverAddressText } from '../utils/serverIp'
import { useEffect, useMemo, useState } from 'react'
import { Outlet, useLocation, useNavigate } from 'react-router'
import { Avatar, Badge, Button, Dropdown, Flex, Layout, Select, Spin, Tooltip } from 'antd'
import type { MenuProps } from 'antd'
import {
  ApartmentOutlined,
  AppstoreOutlined,
  AuditOutlined,
  BellOutlined,
  ClockCircleOutlined,
  CloudServerOutlined,
  CloudUploadOutlined,
  ClusterOutlined,
  CodeOutlined,
  ContainerOutlined,
  CrownOutlined,
  DashboardOutlined,
  DatabaseOutlined,
  DeploymentUnitOutlined,
  DesktopOutlined,
  GlobalOutlined,
  KeyOutlined,
  LaptopOutlined,
  LockOutlined,
  LogoutOutlined,
  MenuFoldOutlined,
  MenuUnfoldOutlined,
  MoonOutlined,
  SafetyCertificateOutlined,
  SafetyOutlined,
  SearchOutlined,
  SettingOutlined,
  SunOutlined,
  SyncOutlined,
  TeamOutlined,
  UserOutlined,
} from '@ant-design/icons'

import { api, subscribeApiError, type User } from '../api'
import ChangePasswordModal from '../components/ChangePasswordModal'
import CommandPalette from '../components/common/CommandPalette'
import IncidentBanner from '../components/common/IncidentBanner'
import OpsHubLogo from '../components/common/OpsHubLogo'
import QuotaMeter from '../components/common/QuotaMeter'
import StatusPill from '../components/common/StatusPill'
import TaskStreamDrawer from '../components/common/TaskStreamDrawer'
import { CapabilitiesProvider, useCapabilities } from '../contexts/CapabilitiesContext'
import { HostScopeProvider, useHostScope } from '../contexts/HostScopeContext'
import { TaskStreamProvider, useTaskStream } from '../contexts/TaskStreamContext'
import { fetchPublicBootstrap, isSystemUpgradingError, isUnlimitedLimit } from '../services/capabilities'
import { subscribeUpgradeStatusUpdated, sysupgradeApi } from '../services/sysupgradeApi'
import { wave2Api } from '../services/wave2Api'
import { useOpsHubTheme, type ThemePreference } from '../theme/ThemeProvider'
import { applyFaviconUrl } from '../utils/whitelabel'
import { canManageUpgrades, hasAvailableUpgrade } from '../v21SetupUpgradeLogic.mjs'

const { Header, Sider, Content } = Layout

interface NavItem {
  path: string
  label: string
  icon: React.ReactNode
  badge?: string
  badgeTone?: 'dim' | 'err' | 'brand' | 'ee'
  dot?: boolean
  dotTitle?: string
}

interface NavGroup {
  label: string
  items: NavItem[]
}

const SIDEBAR_STORAGE_KEY = 'opshub.sidebar.collapsed'

const ROUTE_TITLES: Record<string, string> = {
  '/': '总览',
  '/servers': '服务器资产',
  '/sites': '网站与 SSL 证书',
  '/runtimes': '运行环境',
  '/databases': '数据库',
  '/docker': '容器与 Compose',
  '/apps': '应用商店',
  '/cron': '计划任务',
  '/backups': '备份与容灾恢复',
  '/security': '安全中心',
  '/alerts': '告警与通知',
  '/governance': '治理中心',
  '/audit': '审计日志',
  '/settings': '系统设置',
}

function resolveNavIcon(iconName?: string): React.ReactNode {
  const key = (iconName || '').trim().toLowerCase()
  switch (key) {
    case 'governance':
    case 'shield':
    case 'safety':
    case 'safety-certificate':
    case 'approval':
      return <SafetyCertificateOutlined className="oh-nav-icon" />
    case 'security':
    case 'lock':
    case 'waf':
      return <LockOutlined className="oh-nav-icon" />
    case 'org':
    case 'organization':
    case 'apartment':
    case 'hierarchy':
      return <ApartmentOutlined className="oh-nav-icon" />
    case 'team':
    case 'users':
    case 'rbac':
    case 'roles':
      return <TeamOutlined className="oh-nav-icon" />
    case 'cluster':
    case 'ha':
    case 'topology':
      return <ClusterOutlined className="oh-nav-icon" />
    case 'audit':
    case 'compliance':
    case 'siem':
      return <AuditOutlined className="oh-nav-icon" />
    case 'terminal':
    case 'bastion':
    case 'replay':
    case 'code':
      return <CodeOutlined className="oh-nav-icon" />
    case 'sso':
    case 'key':
    case 'identity':
      return <KeyOutlined className="oh-nav-icon" />
    case 'crown':
    case 'ee':
    case 'enterprise':
      return <CrownOutlined className="oh-nav-icon" />
    case 'database':
    case 'db':
      return <DatabaseOutlined className="oh-nav-icon" />
    case 'server':
    case 'servers':
    case 'hosts':
      return <CloudServerOutlined className="oh-nav-icon" />
    case 'bell':
    case 'alert':
    case 'alerts':
    case 'oncall':
      return <BellOutlined className="oh-nav-icon" />
    case 'setting':
    case 'settings':
      return <SettingOutlined className="oh-nav-icon" />
    case 'dashboard':
    case 'sla':
      return <DashboardOutlined className="oh-nav-icon" />
    case 'backup':
    case 'backups':
      return <CloudUploadOutlined className="oh-nav-icon" />
    case 'cron':
    case 'schedule':
      return <ClockCircleOutlined className="oh-nav-icon" />
    case 'site':
    case 'sites':
    case 'global':
      return <GlobalOutlined className="oh-nav-icon" />
    case 'docker':
    case 'container':
      return <ContainerOutlined className="oh-nav-icon" />
    default:
      return <AppstoreOutlined className="oh-nav-icon" />
  }
}

function resolveRouteTitle(pathname: string, extraItems: { path: string; label: string }[]): string {
  if (ROUTE_TITLES[pathname]) return ROUTE_TITLES[pathname]
  if (pathname.startsWith('/servers/')) return '单机工作台'
  const extra = extraItems.find((item) => pathname === item.path || pathname.startsWith(`${item.path}/`))
  if (extra) return extra.label
  const matched = Object.entries(ROUTE_TITLES).find(([prefix]) => prefix !== '/' && pathname.startsWith(`${prefix}/`))
  return matched ? matched[1] : '控制台'
}

function AppShellInner({ user }: { user: User }) {
  const navigate = useNavigate()
  const location = useLocation()
  const { preference, resolved, setPreference } = useOpsHubTheme()
  const { capabilities } = useCapabilities()
  const { servers, scopeServerId, setScopeServerId, selectedServer } = useHostScope()
  const { runningCount, setDrawerOpen } = useTaskStream()

  const [collapsed, setCollapsed] = useState<boolean>(() => {
    try {
      return localStorage.getItem(SIDEBAR_STORAGE_KEY) === '1'
    } catch {
      return false
    }
  })
  const [cmdOpen, setCmdOpen] = useState(false)
  const [pwOpen, setPwOpen] = useState(false)
  const [firingAlertCount, setFiringAlertCount] = useState<number | null>(null)
  const [systemUpgrading, setSystemUpgrading] = useState(false)
  const [hasSystemUpdate, setHasSystemUpdate] = useState(false)

  const canUpgrade = canManageUpgrades(capabilities.actor.role, capabilities.actor.permissions)

  // [BUG-V21-03] Show restrained accent blue dot on "系统设置" ONLY for owner/system:write
  // when /api/system/upgrade/status reports an available update (and sync immediately after manual check).
  useEffect(() => {
    if (!canUpgrade) {
      setHasSystemUpdate(false)
      return
    }
    let alive = true
    const controller = new AbortController()
    void sysupgradeApi
      .status(controller.signal)
      .then((res) => {
        if (alive) setHasSystemUpdate(hasAvailableUpgrade(res))
      })
      .catch(() => {})
    const unsub = subscribeUpgradeStatusUpdated((hasUpdate) => {
      if (alive) setHasSystemUpdate(hasUpdate)
    })
    return () => {
      alive = false
      controller.abort()
      unsub()
    }
  }, [canUpgrade])

  // Listen for 503 SYSTEM_UPGRADING without forcing logout or spamming error toasts.
  useEffect(() => {
    return subscribeApiError((err) => {
      if (isSystemUpgradingError(err)) {
        setSystemUpgrading(true)
      }
    })
  }, [])

  // Auto-clear maintenance banner once /api/public/bootstrap & /api/system/upgrade/status recover.
  useEffect(() => {
    if (!systemUpgrading) return
    let alive = true
    const timer = window.setInterval(() => {
      void fetch('/api/system/upgrade/status', { credentials: 'same-origin', cache: 'no-store' })
        .then((res) => (res.ok ? res.json() : null))
        .then((data) => {
          if (!alive || !data || typeof data !== 'object') return
          if (!data.maintenance_mode) {
            setSystemUpgrading(false)
          }
        })
        .catch(() => {})
    }, 3000)
    return () => {
      alive = false
      window.clearInterval(timer)
    }
  }, [systemUpgrading])

  useEffect(() => {
    let alive = true
    const fetchCount = () => {
      void wave2Api
        .listAlertEvents({ state: 'firing', limit: 1 })
        .then((res) => {
          if (alive) setFiringAlertCount(res.summary?.active_total ?? 0)
        })
        .catch(() => {})
    }
    fetchCount()
    const timer = window.setInterval(fetchCount, 30_000)
    return () => {
      alive = false
      window.clearInterval(timer)
    }
  }, [location.pathname])

  const toggleCollapsed = () => {
    setCollapsed((prev) => {
      const next = !prev
      try {
        localStorage.setItem(SIDEBAR_STORAGE_KEY, next ? '1' : '0')
      } catch {
        /* ignore */
      }
      return next
    })
  }

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setCmdOpen((open) => !open)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [])

  // Sync browser document.title & white-label favicon with active route and capabilities.ui
  useEffect(() => {
    const brandName = capabilities.ui.brand_name || 'OpsHub'
    const routeTitle = resolveRouteTitle(location.pathname, capabilities.ui.extra_nav_items)
    document.title = `${routeTitle} · ${brandName}`
  }, [location.pathname, capabilities.ui.brand_name, capabilities.ui.extra_nav_items])

  useEffect(() => {
    if (capabilities.ui.favicon_url) {
      applyFaviconUrl(capabilities.ui.favicon_url)
    }
  }, [capabilities.ui.favicon_url])

  const offlineCount = useMemo(() => servers.filter((s) => !s.online).length, [servers])
  const onlineCount = servers.length - offlineCount
  const activeAlertsCount = firingAlertCount !== null ? firingAlertCount : offlineCount

  const isEE = capabilities.edition === 'ee'
  const hostQuota = capabilities.quotas.managed_hosts
  const seatQuota = capabilities.quotas.admin_seats
  const hostBadge = isUnlimitedLimit(hostQuota.limit)
    ? String(servers.length)
    : `${hostQuota.used}/${hostQuota.limit}`

  const quotaOrLicenseNotice = useMemo<{ severity: 'warning' | 'error'; title: string } | null>(() => {
    const lic = capabilities.license
    if (lic.status === 'expired' || lic.status === 'invalid') {
      return {
        severity: 'warning',
        title: '企业版 License 已过期或无效。存量主机运维、终端、文件与备份导出 100% 不受影响，导入新 License 即可恢复扩容与 EE 能力。',
      }
    }
    if (lic.status === 'grace') {
      return {
        severity: 'warning',
        title: `企业版 License 处于宽限期${lic.days_remaining !== null ? `（剩余 ${lic.days_remaining} 天）` : ''}，请尽快续期导入以保持扩容与 EE 治理功能连续可用。`,
      }
    }
    if (hostQuota.exceeded || seatQuota.exceeded) {
      const parts: string[] = []
      if (hostQuota.exceeded) parts.push(`纳管主机 ${hostQuota.used}/${hostQuota.limit} 台`)
      if (seatQuota.exceeded) parts.push(`管理员席位 ${seatQuota.used}/${seatQuota.limit} 席`)
      return {
        severity: 'warning',
        title: `当前资源已超出免费软上限（${parts.join('，')}）。存量主机与全部运维功能永久不受限，仅暂停继续新增。`,
      }
    }
    return null
  }, [capabilities.license, hostQuota, seatQuota])

  const navGroups: NavGroup[] = useMemo(() => {
    const governanceBadge = !isEE ? '✦ EE' : undefined
    const governanceBadgeTone: NavItem['badgeTone'] = 'ee'

    const base: NavGroup[] = [
      {
        label: '概览与资产',
        items: [
          { path: '/', label: '总览', icon: <DashboardOutlined className="oh-nav-icon" /> },
          {
            path: '/servers',
            label: '服务器',
            icon: <CloudServerOutlined className="oh-nav-icon" />,
            badge: hostBadge,
            badgeTone: 'dim',
          },
        ],
      },
      {
        label: '业务与环境',
        items: [
          { path: '/sites', label: '网站', icon: <GlobalOutlined className="oh-nav-icon" /> },
          {
            path: '/runtimes',
            label: '运行环境',
            icon: <DeploymentUnitOutlined className="oh-nav-icon" />,
          },
          { path: '/databases', label: '数据库', icon: <DatabaseOutlined className="oh-nav-icon" /> },
          { path: '/docker', label: '容器', icon: <ContainerOutlined className="oh-nav-icon" /> },
          { path: '/apps', label: '应用商店', icon: <AppstoreOutlined className="oh-nav-icon" /> },
        ],
      },
      {
        label: '运维与安全',
        items: [
          { path: '/cron', label: '计划任务', icon: <ClockCircleOutlined className="oh-nav-icon" /> },
          { path: '/backups', label: '备份', icon: <CloudUploadOutlined className="oh-nav-icon" /> },
          { path: '/security', label: '安全中心', icon: <SafetyCertificateOutlined className="oh-nav-icon" /> },
          {
            path: '/alerts',
            label: '告警与通知',
            icon: <BellOutlined className="oh-nav-icon" />,
            badge: activeAlertsCount > 0 ? String(activeAlertsCount) : undefined,
            badgeTone: 'err',
          },
        ],
      },
      {
        label: '企业治理与系统',
        items: [
          {
            path: '/governance',
            label: '治理中心',
            icon: <SafetyOutlined className="oh-nav-icon" />,
            badge: governanceBadge,
            badgeTone: governanceBadgeTone,
          },
          { path: '/audit', label: '审计日志', icon: <AuditOutlined className="oh-nav-icon" /> },
          {
            path: '/settings',
            label: '系统设置',
            icon: <SettingOutlined className="oh-nav-icon" />,
            dot: canUpgrade && hasSystemUpdate,
            dotTitle: '发现新版本可升级',
          },
        ],
      },
    ]

    if (capabilities.ui.extra_nav_items.length > 0) {
      // Enforce the 14-item top-level navigation red line: deduplicate extra_nav_items
      // against built-in routes by base path (ignoring query tabs like /settings?tab=ha
      // or /governance?tab=recordings which already live inside their parent pages).
      const normalizeBasePath = (p: string) => p.split('?')[0].replace(/\/+$/, '') || '/'
      const existingBasePaths = new Set(base.flatMap((g) => g.items.map((i) => normalizeBasePath(i.path))))
      const extraByGroup = new Map<string, NavItem[]>()
      for (const ext of capabilities.ui.extra_nav_items) {
        if (!ext.path) continue
        const basePath = normalizeBasePath(ext.path)
        if (existingBasePaths.has(basePath)) continue
        existingBasePaths.add(basePath)
        const groupName = (ext.group || '').trim() || '企业扩展'
        const navItem: NavItem = {
          path: ext.path,
          label: ext.label,
          icon: resolveNavIcon(ext.icon),
          badge: ext.badge,
          badgeTone: 'ee',
        }
        const existingGroup = base.find((g) => g.label === groupName)
        if (existingGroup) {
          existingGroup.items.push(navItem)
        } else {
          const list = extraByGroup.get(groupName) ?? []
          list.push(navItem)
          extraByGroup.set(groupName, list)
        }
      }
      for (const [groupLabel, items] of extraByGroup.entries()) {
        base.push({ label: groupLabel, items })
      }
    }

    return base
  }, [hostBadge, activeAlertsCount, isEE, canUpgrade, hasSystemUpdate, capabilities.ui.extra_nav_items])

  const isActive = (path: string) => {
    if (path === '/') return location.pathname === '/'
    return location.pathname === path || location.pathname.startsWith(`${path}/`)
  }

  const logout = async () => {
    await api.logout().catch(() => {})
    navigate('/login', { replace: true })
  }

  const themeMenuItems: MenuProps['items'] = [
    { key: 'dark', icon: <MoonOutlined />, label: '深石板暗色' },
    { key: 'light', icon: <SunOutlined />, label: '冰川云浅色' },
    { key: 'system', icon: <LaptopOutlined />, label: '跟随系统' },
  ]

  const mfaEnabled = user.mfa_enabled ?? user.totp_enabled
  const userMenuItems: MenuProps['items'] = [
    {
      key: 'security',
      icon: <SafetyCertificateOutlined />,
      label: (
        <Flex align="center" justify="space-between" gap={12}>
          <span>账号与 2FA 安全</span>
          <StatusPill
            tone={mfaEnabled === true ? 'ok' : mfaEnabled === false ? 'warn' : 'neutral'}
            dot={false}
            label={mfaEnabled === true ? '已开启' : mfaEnabled === false ? '未开启' : '未配置'}
          />
        </Flex>
      ),
      onClick: () => navigate('/settings?tab=security'),
    },
    {
      key: 'sessions',
      icon: <DesktopOutlined />,
      label: '在线会话管理',
      onClick: () => navigate('/settings?tab=security'),
    },
    { key: 'password', icon: <KeyOutlined />, label: '修改密码', onClick: () => setPwOpen(true) },
    { type: 'divider' },
    { key: 'logout', icon: <LogoutOutlined />, label: '退出登录', danger: true, onClick: logout },
  ]

  return (
    <Layout style={{ minHeight: '100vh', background: 'var(--oh-bg-canvas)' }}>
      <Sider
        width={228}
        collapsedWidth={64}
        collapsed={collapsed}
        breakpoint="lg"
        onBreakpoint={(broken) => {
          if (broken) setCollapsed(true)
        }}
        trigger={null}
        className="oh-sidebar"
      >
        <div className="oh-sidebar-inner">
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: collapsed ? 'center' : 'space-between',
              padding: collapsed ? '4px 0 12px' : '4px 6px 12px',
              marginBottom: 8,
              borderBottom: '1px solid var(--oh-sidebar-border)',
              cursor: 'pointer',
              minWidth: 0,
              overflow: 'hidden',
            }}
            onClick={() => navigate('/')}
          >
            <OpsHubLogo
              collapsed={collapsed}
              size={28}
              edition={capabilities.edition}
              buildEdition={capabilities.build_edition}
              brandName={capabilities.ui.brand_name}
              logoSvg={capabilities.ui.logo_svg}
              hideBadge={capabilities.ui.hide_badge}
            />
          </div>

          <nav className="oh-sidebar-nav" aria-label="主导航">
            {navGroups.map((group) => (
              <div key={group.label} className="oh-nav-group">
                {!collapsed && <div className="oh-nav-group-label">{group.label}</div>}
                {group.items.map((item) => {
                  const active = isActive(item.path)
                  const btn = (
                    <button
                      key={item.path}
                      type="button"
                      className={`oh-nav-item${active ? ' active' : ''}${collapsed ? ' collapsed' : ''}`}
                      onClick={() => navigate(item.path)}
                    >
                      <span className="oh-nav-item-left">
                        {item.icon}
                        {!collapsed && <span>{item.label}</span>}
                      </span>
                      {!collapsed && item.badge && (
                        <span className={`oh-nav-badge ${item.badgeTone ?? 'dim'}`}>{item.badge}</span>
                      )}
                      {!collapsed && !item.badge && item.dot && (
                        <span
                          className="oh-nav-dot"
                          title={item.dotTitle}
                          aria-label={item.dotTitle || '有新版本更新'}
                        />
                      )}
                    </button>
                  )
                  return collapsed ? (
                    <Tooltip key={item.path} title={item.label} placement="right">
                      {btn}
                    </Tooltip>
                  ) : (
                    btn
                  )
                })}
              </div>
            ))}
          </nav>

          <div style={{ paddingTop: 8 }}>
            <QuotaMeter
              capabilities={capabilities}
              collapsed={collapsed}
              onClick={() => navigate('/settings?tab=license')}
            />
          </div>
        </div>
      </Sider>

      <Layout style={{ background: 'var(--oh-bg-canvas)', minWidth: 0 }}>
        <Header className="oh-topbar">
          <Flex align="center" gap={8} style={{ minWidth: 0 }}>
            <Tooltip title={collapsed ? '展开侧边栏' : '折叠侧边栏'}>
              <Button
                type="text"
                size="small"
                icon={collapsed ? <MenuUnfoldOutlined /> : <MenuFoldOutlined />}
                onClick={toggleCollapsed}
                aria-label={collapsed ? '展开侧边栏' : '折叠侧边栏'}
              />
            </Tooltip>

            <Select
              size="small"
              className="oh-host-select"
              value={scopeServerId}
              onChange={(val) => setScopeServerId(val)}
              popupMatchSelectWidth={400}
              labelRender={({ label }) => {
                if (!selectedServer) return label
                const { publicIP, privateIP } = resolveServerDisplayIPs(selectedServer)
                return <span title={serverAddressText(selectedServer)}>{selectedServer.name} · {publicIP ?? privateIP ?? '-'}</span>
              }}
              showSearch={{ optionFilterProp: 'label' }}
              options={[
                {
                  value: 'all',
                  label: `全部主机（${onlineCount}/${servers.length} 在线）`,
                },
                ...servers.map((s) => ({
                  value: s.id,
                  label: `${s.online ? '●' : '○'} ${s.name} · ${serverAddressText(s)}`,
                })),
              ]}
            />

            {selectedServer && (
              <Tooltip title={`进入 ${selectedServer.name} 单机工作台`}>
                <Button
                  size="small"
                  icon={<DesktopOutlined />}
                  onClick={() => navigate(`/servers/${selectedServer.id}`)}
                />
              </Tooltip>
            )}
          </Flex>

          <button
            type="button"
            className="oh-cmd-trigger"
            onClick={() => setCmdOpen(true)}
            aria-label="打开全局命令搜索"
          >
            <Flex align="center" gap={7} style={{ minWidth: 0 }}>
              <SearchOutlined />
              <span className="oh-cmd-text" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                搜索主机、站点、容器、路由或快捷操作…
              </span>
            </Flex>
            <span className="oh-kbd oh-cmd-kbd">⌘K</span>
          </button>

          <Flex align="center" gap={6} style={{ flexShrink: 0 }}>
            <Tooltip title="后台任务流">
              <Badge count={runningCount} size="small">
                <Button
                  type="text"
                  size="small"
                  icon={<SyncOutlined spin={runningCount > 0} />}
                  onClick={() => setDrawerOpen(true)}
                  aria-label="后台任务流"
                />
              </Badge>
            </Tooltip>

            <Tooltip title={activeAlertsCount > 0 ? `${activeAlertsCount} 台主机离线或待处理告警` : '告警与通知'}>
              <Badge count={activeAlertsCount} size="small" overflowCount={99}>
                <Button
                  type="text"
                  size="small"
                  icon={<BellOutlined />}
                  onClick={() => navigate('/alerts')}
                  aria-label="告警与通知"
                />
              </Badge>
            </Tooltip>

            <Dropdown
              menu={{
                items: themeMenuItems,
                selectedKeys: [preference],
                onClick: ({ key }) => setPreference(key as ThemePreference),
              }}
              trigger={['click']}
            >
              <Tooltip title="切换外观主题">
                <Button
                  type="text"
                  size="small"
                  icon={resolved === 'dark' ? <MoonOutlined /> : <SunOutlined />}
                  aria-label="切换外观主题"
                />
              </Tooltip>
            </Dropdown>

            <Dropdown menu={{ items: userMenuItems }} trigger={['click']}>
              <Button
                type="text"
                size="small"
                style={{ display: 'inline-flex', alignItems: 'center', gap: 7, paddingInline: 6 }}
              >
                <Avatar size={22} icon={<UserOutlined />} style={{ background: 'var(--oh-brand)' }} />
                <span className="oh-user-name" style={{ fontWeight: 600, fontSize: 12.5 }}>{user.username}</span>
              </Button>
            </Dropdown>
          </Flex>
        </Header>

        <Content style={{ padding: '18px 20px 28px', minWidth: 0 }}>
          {systemUpgrading && (
            <div style={{ marginBottom: 14 }}>
              <IncidentBanner
                severity="warning"
                dismissible={false}
                title="系统正在执行受控版本升级，写操作已短暂静默，请勿重复操作（完成后自动恢复）"
                action={
                  <Button size="small" onClick={() => navigate('/settings?tab=license')}>
                    查看升级进度
                  </Button>
                }
              />
            </div>
          )}
          {quotaOrLicenseNotice && (
            <div style={{ marginBottom: 14 }}>
              <IncidentBanner
                severity={quotaOrLicenseNotice.severity}
                title={quotaOrLicenseNotice.title}
                action={
                  <Button size="small" onClick={() => navigate('/settings?tab=license')}>
                    查看版本与授权
                  </Button>
                }
              />
            </div>
          )}
          <Outlet />
        </Content>

        <CommandPalette open={cmdOpen} onClose={() => setCmdOpen(false)} />
        <TaskStreamDrawer />
        <ChangePasswordModal open={pwOpen} onClose={() => setPwOpen(false)} />
      </Layout>
    </Layout>
  )
}

export default function AppShell() {
  const navigate = useNavigate()
  const [user, setUser] = useState<User | null>(null)

  useEffect(() => {
    let alive = true
    fetchPublicBootstrap()
      .then((info) => {
        if (!alive) return
        if (info.setup_required) {
          navigate('/setup', { replace: true })
          return
        }
        return api
          .me()
          .then((u) => {
            if (alive) setUser(u)
          })
          .catch(() => {
            if (alive) navigate('/login', { replace: true })
          })
      })
      .catch(() => {
        if (!alive) return
        api
          .me()
          .then((u) => {
            if (alive) setUser(u)
          })
          .catch(() => {
            if (alive) navigate('/login', { replace: true })
          })
      })
    return () => {
      alive = false
    }
  }, [navigate])

  if (!user) {
    return <Spin fullscreen />
  }

  return (
    <CapabilitiesProvider>
      <HostScopeProvider>
        <TaskStreamProvider>
          <AppShellInner user={user} />
        </TaskStreamProvider>
      </HostScopeProvider>
    </CapabilitiesProvider>
  )
}
