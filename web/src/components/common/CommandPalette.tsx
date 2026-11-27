import { resolveServerDisplayIPs, serverAddressText } from '../../utils/serverIp'
import { useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate } from 'react-router'
import { Flex, Input, Modal, Typography } from 'antd'
import type { InputRef } from 'antd'
import {
  AppstoreOutlined,
  AuditOutlined,
  BellOutlined,
  ClockCircleOutlined,
  CloudServerOutlined,
  CloudUploadOutlined,
  CodeOutlined,
  ContainerOutlined,
  DashboardOutlined,
  DatabaseOutlined,
  DeploymentUnitOutlined,
  FolderOutlined,
  GlobalOutlined,
  PlusOutlined,
  SafetyCertificateOutlined,
  SearchOutlined,
  SettingOutlined,
} from '@ant-design/icons'

import { dockerApi, webApi, type Container, type Site } from '../../api'
import { useCapabilities } from '../../contexts/CapabilitiesContext'
import { useHostScope } from '../../contexts/HostScopeContext'
import { formatQuotaLimit, isUnlimitedLimit } from '../../services/capabilities'
import StatusPill from './StatusPill'

interface CommandItem {
  id: string
  group: string
  label: string
  description?: string
  keywords: string
  icon: React.ReactNode
  badge?: React.ReactNode
  run: () => void
}

interface Props {
  open: boolean
  onClose: () => void
}

export default function CommandPalette({ open, onClose }: Props) {
  const navigate = useNavigate()
  const { servers, setScopeServerId } = useHostScope()
  const { capabilities, hostsAtLimit, openQuotaModal } = useCapabilities()
  const [query, setQuery] = useState('')
  const [activeIndex, setActiveIndex] = useState(0)
  const [sites, setSites] = useState<Site[]>([])
  const [containers, setContainers] = useState<Container[]>([])
  const inputRef = useRef<InputRef>(null)

  useEffect(() => {
    if (!open) return
    setQuery('')
    setActiveIndex(0)
    setTimeout(() => inputRef.current?.focus(), 40)
    let cancelled = false
    const controller = new AbortController()
    void Promise.allSettled([webApi.sites(), dockerApi.overview(undefined, controller.signal)]).then(([sRes, dRes]) => {
      if (cancelled) return
      if (sRes.status === 'fulfilled') setSites(sRes.value)
      if (dRes.status === 'fulfilled') setContainers(dRes.value.containers)
    })
    return () => {
      cancelled = true
      controller.abort()
    }
  }, [open])

  const items = useMemo<CommandItem[]>(() => {
    const go = (path: string) => {
      onClose()
      navigate(path)
    }

    const hostActions: CommandItem[] = servers.flatMap((s) => [
      {
        id: `host-${s.id}`,
        group: '纳管服务器',
        label: `${s.name} · 单机工作台`,
        description: serverAddressText(s),
        keywords: `${s.name} ${resolveServerDisplayIPs(s).all.join(' ')} ${s.host.hostname} server host`,
        icon: <CloudServerOutlined />,
        badge: <StatusPill tone={s.online ? 'ok' : 'err'} label={s.online ? '在线' : '离线'} />,
        run: () => {
          setScopeServerId(s.id)
          go(`/servers/${s.id}`)
        },
      },
      {
        id: `term-${s.id}`,
        group: '节点快捷直达',
        label: `打开 ${s.name} Web 终端`,
        keywords: `terminal ssh shell 终端 ${s.name}`,
        icon: <CodeOutlined />,
        badge: <span className="oh-kbd">Terminal</span>,
        run: () => go(`/servers/${s.id}?tab=terminal`),
      },
      {
        id: `files-${s.id}`,
        group: '节点快捷直达',
        label: `浏览 ${s.name} 文件系统`,
        keywords: `file 文件 ${s.name}`,
        icon: <FolderOutlined />,
        badge: <span className="oh-kbd">Files</span>,
        run: () => go(`/servers/${s.id}?tab=files`),
      },
    ])

    const quickOps: CommandItem[] = [
      {
        id: 'op-add-server',
        group: '快捷运维',
        label: '接入新 Linux 服务器',
        keywords: 'add server enroll agent 接入 服务器',
        icon: <PlusOutlined />,
        badge:
          isUnlimitedLimit(capabilities.quotas.managed_hosts.limit) ? (
            <StatusPill tone="ee" dot={false} label="EE 不限" />
          ) : (
            <StatusPill
              tone={hostsAtLimit ? 'warn' : 'brand'}
              dot={false}
              label={`CE ${capabilities.quotas.managed_hosts.used}/${formatQuotaLimit(capabilities.quotas.managed_hosts.limit)}`}
            />
          ),
        run: () => {
          onClose()
          if (hostsAtLimit) openQuotaModal('hosts')
          else navigate('/servers?add=1')
        },
      },
    ]

    const routeItems: CommandItem[] = [
      { id: 'r-dash', group: '页面导航', label: '总览 Dashboard', keywords: 'dashboard overview 总览 首页', icon: <DashboardOutlined />, run: () => go('/') },
      { id: 'r-servers', group: '页面导航', label: '服务器资产', keywords: 'servers hosts 服务器 主机', icon: <CloudServerOutlined />, run: () => go('/servers') },
      { id: 'r-sites', group: '页面导航', label: '网站与 SSL 证书', keywords: 'sites nginx ssl cert 网站 证书', icon: <GlobalOutlined />, run: () => go('/sites') },
      { id: 'r-runtimes', group: '页面导航', label: '运行环境（PHP / Node / Python / Java）', keywords: 'runtimes php node python java 运行环境', icon: <DeploymentUnitOutlined />, run: () => go('/runtimes') },
      { id: 'r-db', group: '页面导航', label: '数据库管理', keywords: 'databases mysql postgres redis 数据库', icon: <DatabaseOutlined />, run: () => go('/databases') },
      { id: 'r-docker', group: '页面导航', label: '容器与 Compose', keywords: 'docker compose containers images 容器', icon: <ContainerOutlined />, run: () => go('/docker') },
      { id: 'r-apps', group: '页面导航', label: '应用商店', keywords: 'apps store templates 应用商店', icon: <AppstoreOutlined />, run: () => go('/apps') },
      { id: 'r-cron', group: '页面导航', label: '计划任务', keywords: 'cron schedule 计划任务 定时', icon: <ClockCircleOutlined />, run: () => go('/cron') },
      { id: 'r-backups', group: '页面导航', label: '备份与恢复', keywords: 'backups s3 restore 备份 恢复', icon: <CloudUploadOutlined />, run: () => go('/backups') },
      { id: 'r-security', group: '页面导航', label: '安全中心与防火墙', keywords: 'security firewall ufw waf 安全 防火墙', icon: <SafetyCertificateOutlined />, run: () => go('/security') },
      { id: 'r-alerts', group: '页面导航', label: '告警与通知渠道', keywords: 'alerts notifications webhook smtp 告警 通知', icon: <BellOutlined />, run: () => go('/alerts') },
      {
        id: 'r-governance',
        group: '页面导航',
        label: '治理中心（组织 / RBAC / 审批 / SSO）',
        keywords: 'governance org rbac sod approval jit sso 治理 审批 组织 角色',
        icon: <SafetyCertificateOutlined />,
        badge: capabilities.edition === 'ee' ? undefined : <StatusPill tone="ee" dot={false} label="✦ EE" />,
        run: () => go('/governance'),
      },
      { id: 'r-audit', group: '页面导航', label: '审计日志', keywords: 'audit logs export 审计 日志', icon: <AuditOutlined />, run: () => go('/audit') },
      { id: 'r-settings', group: '页面导航', label: '系统设置与版本授权', keywords: 'settings license theme 2fa 设置 授权', icon: <SettingOutlined />, run: () => go('/settings') },
    ]

    const siteItems: CommandItem[] = sites.map((site) => ({
      id: `site-${site.id}`,
      group: '网站域名',
      label: `${site.domains[0]} · ${site.server_name}`,
      keywords: `site nginx domain 网站 域名 ${site.domains.join(' ')} ${site.server_name}`,
      icon: <GlobalOutlined />,
      badge: <span className="oh-kbd">Site</span>,
      run: () => {
        setScopeServerId(site.server_id)
        go('/sites')
      },
    }))

    const containerItems: CommandItem[] = containers.slice(0, 60).map((c) => ({
      id: `ctr-${c.server_id}-${c.id}`,
      group: '容器实例',
      label: `${c.name} · ${c.server_name}`,
      keywords: `docker container compose 容器 ${c.name} ${c.image} ${c.project ?? ''} ${c.server_name}`,
      icon: <ContainerOutlined />,
      badge: <StatusPill tone={c.state === 'running' ? 'ok' : 'neutral'} label={c.state === 'running' ? '运行中' : c.state} />,
      run: () => {
        setScopeServerId(c.server_id)
        go(`/servers/${c.server_id}?tab=docker`)
      },
    }))

    return [...quickOps, ...hostActions, ...siteItems, ...containerItems, ...routeItems]
  }, [servers, sites, containers, capabilities, hostsAtLimit, navigate, onClose, openQuotaModal, setScopeServerId])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return items.slice(0, 14)
    return items.filter(
      (item) => item.label.toLowerCase().includes(q) || item.keywords.toLowerCase().includes(q),
    )
  }, [items, query])

  useEffect(() => {
    setActiveIndex(0)
  }, [query])

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      setActiveIndex((i) => (filtered.length ? (i + 1) % filtered.length : 0))
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      setActiveIndex((i) => (filtered.length ? (i - 1 + filtered.length) % filtered.length : 0))
    } else if (e.key === 'Enter' && filtered[activeIndex]) {
      e.preventDefault()
      filtered[activeIndex].run()
    }
  }

  return (
    <Modal
      open={open}
      onCancel={onClose}
      footer={null}
      closable={false}
      width={560}
      styles={{ body: { padding: 14 } }}
      destroyOnHidden
    >
      <Flex
        align="center"
        gap={8}
        style={{
          borderBottom: '1px solid var(--oh-border)',
          paddingBottom: 10,
          marginBottom: 10,
        }}
      >
        <SearchOutlined style={{ color: 'var(--oh-brand)', fontSize: 15 }} />
        <Input
          ref={inputRef}
          variant="borderless"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={handleKeyDown}
          placeholder="搜索服务器、站点域名、容器名、页面、终端或快捷操作…"
          style={{ padding: 0, fontSize: 13.5 }}
        />
        <span className="oh-kbd">ESC</span>
      </Flex>

      <div style={{ maxHeight: 360, overflowY: 'auto' }}>
        {filtered.length === 0 ? (
          <Typography.Text style={{ display: 'block', textAlign: 'center', padding: 24, color: 'var(--oh-text-muted)' }}>
            没有匹配「{query}」的结果
          </Typography.Text>
        ) : (
          filtered.map((item, idx) => {
            const active = idx === activeIndex
            const showGroup = idx === 0 || filtered[idx - 1].group !== item.group
            return (
              <div key={item.id}>
                {showGroup && (
                  <div
                    style={{
                      fontSize: 10.5,
                      fontWeight: 700,
                      color: 'var(--oh-text-muted)',
                      padding: '6px 10px 4px',
                      letterSpacing: '0.04em',
                    }}
                  >
                    {item.group}
                  </div>
                )}
                <button
                  type="button"
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={item.run}
                  style={{
                    width: '100%',
                    border: 'none',
                    borderRadius: 7,
                    padding: '8px 10px',
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 8,
                    fontSize: 12.5,
                    background: active ? 'var(--oh-brand-soft)' : 'transparent',
                    color: active ? 'var(--oh-brand)' : 'var(--oh-text-primary)',
                    textAlign: 'left',
                  }}
                >
                  <Flex align="center" gap={8} style={{ minWidth: 0 }}>
                    <span style={{ opacity: 0.85 }}>{item.icon}</span>
                    <Flex vertical style={{ minWidth: 0 }}>
                      <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', fontWeight: active ? 600 : 500 }}>
                        {item.label}
                      </span>
                      {item.description && <Typography.Text type="secondary" ellipsis={{ tooltip: item.description }}>{item.description}</Typography.Text>}
                    </Flex>
                  </Flex>
                  {item.badge}
                </button>
              </div>
            )
          })
        )}
      </div>

      <Flex
        justify="space-between"
        align="center"
        style={{
          marginTop: 10,
          paddingTop: 8,
          borderTop: '1px solid var(--oh-border)',
          fontSize: 11,
          color: 'var(--oh-text-muted)',
        }}
      >
        <span>↑↓ 选择 · Enter 跳转</span>
        <span>OpsHub ⌘K</span>
      </Flex>
    </Modal>
  )
}
