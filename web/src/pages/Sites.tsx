import { useRequestScope } from '../hooks/useRequestScope'
import { useScopedModal } from '../hooks/useScopedModal'
import { scopedWebEnvs } from '../hostScope.mjs'
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { useSearchParams } from 'react-router'
import {
  App,
  Badge,
  Button,
  Card,
  Checkbox,
  Col,
  Dropdown,
  Empty,
  Flex,
  Form,
  Input,
  Modal,
  Row,
  Segmented,
  Select,
  Space,
  Statistic,
  Switch,
  Table,
  Tabs,
  Tag,
  Tooltip,
  Typography,
} from 'antd'
import type { TableColumnsType } from 'antd'
import {
  CloudOutlined,
  CloudSyncOutlined,
  DeleteOutlined,
  EditOutlined,
  FileTextOutlined,
  HistoryOutlined,
  LockOutlined,
  MoreOutlined,
  PlusOutlined,
  ReloadOutlined,
  RollbackOutlined,
  SaveOutlined,
  SettingOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons'
import dayjs from 'dayjs'

import { siteUrl, webApi, type ServerWebEnv, type Site } from '../api'
import DangerConfirmModal from '../components/common/DangerConfirmModal'
import PageHeader from '../components/common/PageHeader'
import StatusPill from '../components/common/StatusPill'
import StreamOutput, { type StreamJob } from '../components/StreamOutput'
import CertModal from '../components/web/CertModal'
import CertStatus, { certificateDate } from '../components/web/CertStatus'
import EnvSetupModal from '../components/web/EnvSetupModal'
import NginxDiscoveryPanel, { NginxDiscoveryCertificates, useNginxDiscovery } from '../components/web/NginxDiscoveryPanel'
import SiteFormModal from '../components/web/SiteFormModal'
import {
  CertInspectAndSyncDrawer,
  SiteFullBackupModal,
  SiteLiveLogsDrawer,
} from '../components/web/SiteWave56Drawers'
import { useHostScope } from '../contexts/HostScopeContext'
import { computeLineDiff, summarizeLineDiff } from '../lineDiff.mjs'
import { wave1Api, type SiteLiveConfigResponse } from '../services/wave1Api'
import {
  wave2Api,
  type DNSCredential,
  type DNSCredentialSecrets,
  type DNSProviderType,
  type SiteConfigRevision,
} from '../services/wave2Api'
import { certificateEvidence, sameCertificateSelection } from '../siteCertificateEvidence.mjs'

type CertificateSelection = { site: Site; epoch: number; key: number; tab: string }

const TYPE_LABEL: Record<Site['type'], string> = {
  static: '静态',
  proxy: '反向代理',
  redirect: '跳转',
  php: 'PHP',
  app: '托管应用',
}

const DNS_PROVIDER_LABEL: Record<DNSProviderType, string> = {
  aliyun: '阿里云 DNS',
  dnspod: '腾讯云 DNSPod',
  cloudflare: 'Cloudflare',
}

function target(s: Site) {
  if (s.type === 'static') return s.config.root
  if (s.type === 'proxy') return s.config.upstream
  if (s.type === 'php') return s.config.root || s.config.upstream || s.app_instance_id || 'PHP-FPM'
  if (s.type === 'app') return s.config.upstream || s.app_instance_id || '托管应用'
  return `${s.config.redirect_code ?? 301} → ${s.config.redirect_url}`
}

function LogsModal({ site, onClose }: { site: Site | null; onClose: () => void }) {
  const reads = useRequestScope(site?.id)
  const [kind, setKind] = useState<'access' | 'error'>('access')
  const [log, setLog] = useState<string | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const load = useCallback(() => {
    if (!site) return
    const lease = reads.begin()
    if (!lease.current()) return
    setLog(null)
    webApi
      .logs(site.id, kind)
      .then((r) => { if (lease.current()) setLog(r.log) })
      .catch((e: Error) => { if (lease.current()) setErr(e.message) })
  }, [site, kind, reads])
  useEffect(load, [load])
  if (!site) return null
  return (
    <Modal open title={`日志：${site.domains[0]}`} onCancel={onClose} footer={null} width="85vw" style={{ top: 24 }}>
      <Flex gap={8} style={{ marginBottom: 12 }}>
        <Segmented
          value={kind}
          onChange={(v) => setKind(v as typeof kind)}
          options={[
            { value: 'access', label: '访问日志' },
            { value: 'error', label: '错误日志' },
          ]}
        />
        <Button icon={<ReloadOutlined />} onClick={load} />
        <Typography.Text type="secondary" style={{ alignSelf: 'center' }}>
          最近 300 行
        </Typography.Text>
      </Flex>
      {err && <Typography.Text type="danger">{err}</Typography.Text>}
      <pre
        className="oh-code-surface"
        style={{
          height: 'clamp(340px, 68dvh, 760px)',
          overflow: 'auto',
          padding: 12,
          margin: 0,
        }}
      >
        {log === null ? '加载中…' : log || '（暂无日志）'}
      </pre>
    </Modal>
  )
}

function SiteConfigModal({
  site,
  initialView = 'live',
  onClose,
}: {
  site: Site | null
  initialView?: 'live' | 'rendered' | 'diff' | 'revisions'
  onClose: () => void
}) {
  const { message } = App.useApp()
  const reads = useRequestScope(site?.id)
  const [view, setView] = useState<'live' | 'rendered' | 'diff' | 'revisions'>(initialView)
  const [loading, setLoading] = useState(false)
  const [data, setData] = useState<SiteLiveConfigResponse | null>(null)
  const [fallbackOnly, setFallbackOnly] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [revisions, setRevisions] = useState<SiteConfigRevision[]>([])
  const [selectedRev, setSelectedRev] = useState<SiteConfigRevision | null>(null)
  const [rollbackTarget, setRollbackTarget] = useState<SiteConfigRevision | null>(null)

  const loadConfig = useCallback(async () => {
    if (!site) return
    const lease = reads.begin()
    if (!lease.current()) return
    setLoading(true)
    setErr(null)
    setFallbackOnly(false)
    try {
      const [live, revs] = await Promise.all([
        wave1Api.siteLiveConfig(site.id).catch(() => null),
        wave2Api.siteRevisions(site.id).catch(() => []),
      ])
      if (!lease.current()) return
      const revList = Array.isArray(revs) ? revs : []
      setRevisions(revList)
      setSelectedRev((prev) => (prev && revList.some((r) => r.id === prev.id) ? prev : revList[0] ?? null))
      if (live) {
        setData(live)
        if (initialView !== 'revisions') {
          setView(live.exists ? 'live' : 'rendered')
        }
      } else {
        const rendered = await webApi.config(site.id)
        if (!lease.current()) return
        setData({
          site_id: site.id,
          path: '',
          exists: false,
          config: rendered.config,
          live_config: '',
          rendered_config: rendered.config,
        })
        setFallbackOnly(true)
        if (initialView !== 'revisions') setView('rendered')
      }
    } catch (e) {
      if (lease.current()) setErr((e as Error).message)
    } finally {
      if (lease.current()) setLoading(false)
    }
  }, [site, initialView, reads])

  useEffect(() => {
    setView(initialView)
    void loadConfig()
  }, [loadConfig, initialView])

  if (!site) return null

  const liveText = data?.live_config || ''
  const renderedText = data?.rendered_config || data?.config || ''
  const diffRows = computeLineDiff(renderedText, liveText)
  const diffSummary = summarizeLineDiff(diffRows)
  const revDiffRows = selectedRev ? computeLineDiff(liveText || renderedText, selectedRev.config_text || '') : []
  const revDiffSummary = summarizeLineDiff(revDiffRows)

  return (
    <>
      <Modal open title={`Nginx 配置与历史版本：${site.domains[0]}`} onCancel={onClose} footer={null} width="84vw" style={{ top: 24 }}>
        <Flex justify="space-between" align="center" wrap="wrap" gap={8} style={{ marginBottom: 12 }}>
          <Flex align="center" gap={8} wrap="wrap">
            <Segmented
              value={view}
              onChange={(v) => setView(v as typeof view)}
              options={[
                { value: 'live', label: '线上实时配置', disabled: fallbackOnly || !data?.exists },
                { value: 'rendered', label: '控制端渲染草稿' },
                {
                  value: 'diff',
                  label:
                    !fallbackOnly && data?.exists
                      ? `漂移差异 (+${diffSummary.added} / -${diffSummary.removed})`
                      : '漂移差异',
                  disabled: fallbackOnly || !data?.exists,
                },
                { value: 'revisions', label: `历史版本 (${revisions.length})` },
              ]}
            />
            <Button size="small" icon={<ReloadOutlined />} loading={loading} onClick={() => void loadConfig()} />
          </Flex>
          <Flex align="center" gap={8} wrap="wrap">
            {data?.path && (
              <Typography.Text className="oh-mono" style={{ fontSize: 12, color: 'var(--oh-text-muted)' }}>
                {data.path}
              </Typography.Text>
            )}
            <StatusPill
              tone={fallbackOnly ? 'warn' : data?.exists ? 'ok' : 'neutral'}
              label={fallbackOnly ? '仅渲染预览（实时读取不可用）' : data?.exists ? '磁盘配置已落盘' : '磁盘尚未落盘'}
            />
          </Flex>
        </Flex>

        {err && <Typography.Text type="danger">{err}</Typography.Text>}

        {!err && view === 'revisions' ? (
          revisions.length === 0 ? (
            <Empty description="该网站尚无历史配置版本，修改配置后将自动记录快照" />
          ) : (
            <Row gutter={12}>
              <Col xs={24} md={9}>
                <Table<SiteConfigRevision>
                  rowKey="id"
                  size="small"
                  pagination={false}
                  scroll={{ y: 420 }}
                  dataSource={revisions}
                  onRow={(r) => ({
                    onClick: () => setSelectedRev(r),
                    style: {
                      cursor: 'pointer',
                      background: selectedRev?.id === r.id ? 'var(--oh-brand-soft)' : undefined,
                    },
                  })}
                  columns={[
                    {
                      title: '版本记录',
                      key: 'meta',
                      render: (_, r) => (
                        <Flex vertical gap={2}>
                          <span className="oh-mono oh-tabular" style={{ fontSize: 12 }}>
                            {dayjs.unix(r.created_at).format('MM-DD HH:mm:ss')}
                          </span>
                          <span style={{ fontSize: 11.5, color: 'var(--oh-text-muted)' }}>
                            {r.actor || 'system'} · {r.comment || '配置更新'}
                          </span>
                        </Flex>
                      ),
                    },
                    {
                      title: '',
                      key: 'act',
                      width: 72,
                      render: (_, r) => (
                        <Button
                          size="small"
                          type="link"
                          icon={<RollbackOutlined />}
                          onClick={(e) => {
                            e.stopPropagation()
                            setRollbackTarget(r)
                          }}
                        >
                          回滚
                        </Button>
                      ),
                    },
                  ]}
                />
              </Col>
              <Col xs={24} md={15}>
                <Flex justify="space-between" align="center" style={{ marginBottom: 8 }}>
                  <span style={{ fontSize: 12.5 }}>
                    与当前配置对比：
                    <span className="oh-mono oh-tabular" style={{ color: 'var(--oh-ok)', marginLeft: 6 }}>
                      +{revDiffSummary.added}
                    </span>
                    <span className="oh-mono oh-tabular" style={{ color: 'var(--oh-err)', marginLeft: 6 }}>
                      -{revDiffSummary.removed}
                    </span>
                  </span>
                  {selectedRev && (
                    <Button
                      size="small"
                      danger
                      icon={<RollbackOutlined />}
                      onClick={() => setRollbackTarget(selectedRev)}
                    >
                      回滚到此版本
                    </Button>
                  )}
                </Flex>
                <div
                  className="oh-code-surface"
                  style={{
                    height: 430,
                    overflow: 'auto',
                    border: '1px solid var(--oh-code-border)',
                    borderRadius: 8,
                    padding: '6px 0',
                  }}
                >
                  {revDiffRows.map((row, idx) => (
                    <div
                      key={idx}
                      style={{
                        display: 'grid',
                        gridTemplateColumns: '42px 42px 18px 1fr',
                        padding: '1px 10px',
                        whiteSpace: 'pre-wrap',
                        wordBreak: 'break-all',
                        background:
                          row.kind === 'add'
                            ? 'var(--oh-code-add-bg)'
                            : row.kind === 'del'
                              ? 'var(--oh-code-del-bg)'
                              : 'transparent',
                        color:
                          row.kind === 'add'
                            ? 'var(--oh-code-add)'
                            : row.kind === 'del'
                              ? 'var(--oh-code-del)'
                              : 'var(--oh-code-text)',
                      }}
                    >
                      <span className="oh-tabular" style={{ color: 'var(--oh-code-muted)', userSelect: 'none' }}>
                        {row.oldLine ?? ''}
                      </span>
                      <span className="oh-tabular" style={{ color: 'var(--oh-code-muted)', userSelect: 'none' }}>
                        {row.newLine ?? ''}
                      </span>
                      <span style={{ userSelect: 'none' }}>{row.kind === 'add' ? '+' : row.kind === 'del' ? '-' : ' '}</span>
                      <span>{row.line}</span>
                    </div>
                  ))}
                </div>
              </Col>
            </Row>
          )
        ) : !err && view === 'diff' ? (
          <div
            className="oh-code-surface"
            style={{
              height: 'clamp(340px, 64dvh, 720px)',
              overflow: 'auto',
              border: '1px solid var(--oh-code-border)',
              borderRadius: 8,
              padding: '8px 0',
            }}
          >
            {diffSummary.added === 0 && diffSummary.removed === 0 ? (
              <div style={{ padding: '16px 14px', color: 'var(--oh-code-muted)' }}>
                线上磁盘配置与控制端渲染草稿完全一致，无配置漂移。
              </div>
            ) : (
              diffRows.map((row, idx) => (
                <div
                  key={idx}
                  style={{
                    display: 'grid',
                    gridTemplateColumns: '48px 48px 20px 1fr',
                    padding: '1px 10px',
                    whiteSpace: 'pre-wrap',
                    wordBreak: 'break-all',
                    background:
                      row.kind === 'add'
                        ? 'var(--oh-code-add-bg)'
                        : row.kind === 'del'
                          ? 'var(--oh-code-del-bg)'
                          : 'transparent',
                    color:
                      row.kind === 'add'
                        ? 'var(--oh-code-add)'
                        : row.kind === 'del'
                          ? 'var(--oh-code-del)'
                          : 'var(--oh-code-text)',
                  }}
                >
                  <span className="oh-tabular" style={{ color: 'var(--oh-code-muted)', userSelect: 'none' }}>
                    {row.oldLine ?? ''}
                  </span>
                  <span className="oh-tabular" style={{ color: 'var(--oh-code-muted)', userSelect: 'none' }}>
                    {row.newLine ?? ''}
                  </span>
                  <span style={{ userSelect: 'none' }}>{row.kind === 'add' ? '+' : row.kind === 'del' ? '-' : ' '}</span>
                  <span>{row.line}</span>
                </div>
              ))
            )}
          </div>
        ) : (
          <pre
            className="oh-code-surface"
            style={{
              height: 'clamp(340px, 64dvh, 720px)',
              overflow: 'auto',
              padding: 12,
              margin: 0,
              border: '1px solid var(--oh-code-border)',
              borderRadius: 8,
            }}
          >
            {loading ? '正在读取配置…' : view === 'live' ? liveText || '（磁盘配置文件为空）' : renderedText || '（暂无渲染配置）'}
          </pre>
        )}
      </Modal>

      <DangerConfirmModal
        open={rollbackTarget !== null}
        title={`确认回滚 ${site.domains[0]} 的 Nginx 配置？`}
        impact="将把所选历史版本的 Nginx 配置重新落盘、执行 nginx -t 校验并重载服务，同时生成一条新的回滚审计版本记录。"
        diffSummary={
          rollbackTarget
            ? `目标版本：${rollbackTarget.id}\n记录时间：${dayjs.unix(rollbackTarget.created_at).format('YYYY-MM-DD HH:mm:ss')}\n备注：${rollbackTarget.comment || '配置更新'}`
            : undefined
        }
        okText="确认回滚"
        onCancel={() => setRollbackTarget(null)}
        onConfirm={async () => {
          if (!rollbackTarget) return
          await wave2Api.rollbackSiteRevision(site.id, rollbackTarget.id)
          message.success('已回滚至所选配置版本并重载 Nginx')
          setRollbackTarget(null)
          await loadConfig()
        }}
      />
    </>
  )
}

export default function SitesPage() {
  const { message } = App.useApp()
  const { scopeServerId, servers } = useHostScope()
  const modal = useScopedModal(scopeServerId)
  const [params, setParams] = useSearchParams()
  const requestedTab = params.get('tab')
  const tab = !requestedTab || requestedTab === 'discovery' ? 'sites' : requestedTab
  const discovery = useNginxDiscovery(scopeServerId)
  const [sites, setSites] = useState<Site[]>([])
  const [envs, setEnvs] = useState<ServerWebEnv[]>([])
  const [loading, setLoading] = useState(true)
  const [sitesKnown, setSitesKnown] = useState(false)
  const loadEpoch = useRef(0)
  const mounted = useRef(false)
  const [editing, setEditing] = useState<{ site: Site | null } | null>(null)
  const [certSite, setCertSite] = useState<CertificateSelection | null>(null)
  const currentCertSelection = useRef<CertificateSelection | null>(null)
  const certKey = useRef(0)
  const currentTab = useRef(tab)
  const certWrites = useRef(new Set<number>())
  const [pendingCertWrites, setPendingCertWrites] = useState<ReadonlySet<number>>(new Set())
  const [certificateClock, setCertificateClock] = useState(() => Date.now())

  // DNS Credentials state
  const [dnsCreds, setDnsCreds] = useState<DNSCredential[]>([])
  const [dnsLoading, setDnsLoading] = useState(false)
  const [dnsModalOpen, setDnsModalOpen] = useState(false)
  const [editingDns, setEditingDns] = useState<DNSCredential | null>(null)
  const [dnsSaving, setDnsSaving] = useState(false)
  const [deletingDns, setDeletingDns] = useState<DNSCredential | null>(null)
  const [dnsForm] = Form.useForm()
  const dnsProvider: DNSProviderType = Form.useWatch('provider', dnsForm) ?? 'aliyun'

  useEffect(() => {
    const timer = window.setInterval(() => setCertificateClock(Date.now()), 60_000)
    return () => window.clearInterval(timer)
  }, [])
  useLayoutEffect(() => {
    currentTab.current = tab
    if (currentCertSelection.current && currentCertSelection.current.tab !== tab) {
      currentCertSelection.current = null
      setCertSite(null)
    }
  }, [tab])
  const [logsSite, setLogsSite] = useState<Site | null>(null)
  const [liveLogsSite, setLiveLogsSite] = useState<Site | null>(null)
  const [backupSite, setBackupSite] = useState<Site | null>(null)
  const [certSyncOpen, setCertSyncOpen] = useState(false)
  const [configModal, setConfigModal] = useState<{ site: Site; initialView: 'live' | 'revisions' } | null>(null)
  const [envServer, setEnvServer] = useState<{ id: string; name: string } | null>(null)
  const [job, setJob] = useState<StreamJob | null>(null)
  const activeHostScope = useRef(scopeServerId)
  const scopeCurrent = activeHostScope.current === scopeServerId
  const scopedEnvs = scopedWebEnvs(envs, servers, scopeServerId)
  const scopedSites = scopeServerId === 'all' ? sites : sites.filter(s => s.server_id === scopeServerId)
  useLayoutEffect(() => {
    activeHostScope.current = scopeServerId
    loadEpoch.current++
    setEnvServer(null)
    setEditing(null)
    currentCertSelection.current = null
    setCertSite(null)
    setLogsSite(null)
    setLiveLogsSite(null)
    setBackupSite(null)
    setConfigModal(null)
    setCertSyncOpen(false)
  }, [scopeServerId])

  const load = useCallback(async () => {
    const generation = ++loadEpoch.current
    setLoading(true)
    try {
      const [s, e] = await Promise.all([webApi.sites(), webApi.envs()])
      if (generation !== loadEpoch.current) return
      setSites(s)
      setEnvs(e)
      setSitesKnown(true)
      setCertificateClock(Date.now())
    } catch {
      if (generation !== loadEpoch.current) return
      setSitesKnown(false)
      message.error('无法读取网站登记。请刷新后再试。')
    } finally {
      if (generation === loadEpoch.current) setLoading(false)
    }
  }, [message, scopeServerId])

  const loadDNSCreds = useCallback(async () => {
    setDnsLoading(true)
    try {
      const list = await wave2Api.listDNSCredentials()
      setDnsCreds(Array.isArray(list) ? list : [])
    } catch {
      // handled globally
    } finally {
      setDnsLoading(false)
    }
  }, [])

  useLayoutEffect(() => {
    mounted.current = true
    return () => { mounted.current = false }
  }, [])

  useEffect(() => {
    void load()
    void loadDNSCreds()
    return () => { loadEpoch.current++ }
  }, [load, loadDNSCreds])

  const showConfig = (s: Site, initialView: 'live' | 'revisions' = 'live') => {
    setConfigModal({ site: s, initialView })
  }

  const remove = (s: Site) => {
    let removeRoot = false
    modal.confirm({
      title: `删除网站 ${s.domains[0]}？`,
      content: (
        <Space orientation="vertical">
          <Typography.Text>将删除该网站的 Nginx 配置和证书，访问将立即失效。</Typography.Text>
          {s.type === 'static' && (
            <Checkbox onChange={(e) => (removeRoot = e.target.checked)}>
              同时删除网站目录 <Typography.Text code>{s.config.root}</Typography.Text>
            </Checkbox>
          )}
        </Space>
      ),
      okText: '删除',
      okButtonProps: { danger: true },
      onOk: async () => {
        try {
          await webApi.deleteSite(s.id, removeRoot)
          message.success('已删除')
          load()
        } catch (e) {
          message.error((e as Error).message)
        }
      },
    })
  }

  const openCreateDNS = () => {
    setEditingDns(null)
    dnsForm.resetFields()
    dnsForm.setFieldsValue({ provider: 'aliyun' })
    setDnsModalOpen(true)
  }

  const openEditDNS = (c: DNSCredential) => {
    setEditingDns(c)
    dnsForm.resetFields()
    dnsForm.setFieldsValue({ name: c.name, provider: c.provider })
    setDnsModalOpen(true)
  }

  const submitDNS = async () => {
    const v = await dnsForm.validateFields()
    const creds: DNSCredentialSecrets = {}
    if (v.access_key_id?.trim()) creds.access_key_id = v.access_key_id.trim()
    if (v.access_key_secret?.trim()) creds.access_key_secret = v.access_key_secret.trim()
    if (v.secret_id?.trim()) creds.secret_id = v.secret_id.trim()
    if (v.secret_key?.trim()) creds.secret_key = v.secret_key.trim()
    if (v.api_token?.trim()) creds.api_token = v.api_token.trim()
    setDnsSaving(true)
    try {
      if (editingDns) {
        await wave2Api.updateDNSCredential(editingDns.id, {
          name: String(v.name).trim(),
          ...(Object.keys(creds).length > 0 ? { credentials: creds } : {}),
        })
        message.success(`DNS 凭据 ${v.name} 已更新`)
      } else {
        await wave2Api.createDNSCredential({
          name: String(v.name).trim(),
          provider: v.provider,
          credentials: creds,
        })
        message.success(`DNS 凭据 ${v.name} 已加密保存`)
      }
      setDnsModalOpen(false)
      await loadDNSCreds()
    } catch {
      // handled globally
    } finally {
      setDnsSaving(false)
    }
  }

  const ready = scopedEnvs.filter((e) => e.env)
  const inventoryCurrent = sitesKnown && !loading
  const evidenceEpoch = loadEpoch.current
  const certRow = certSite && inventoryCurrent
    ? sites.find((s) => s.id === certSite.site.id && s.server_id === certSite.site.server_id) ?? null : null
  const certViewCurrent = certSite?.tab === tab && sameCertificateSelection(certSite, certRow, evidenceEpoch)
  const isCurrentCert = useCallback(() => Boolean(certViewCurrent && certSite &&
    currentCertSelection.current === certSite && currentTab.current === certSite.tab &&
    sameCertificateSelection(certSite, certRow, loadEpoch.current)), [certSite, certRow, certViewCurrent])
  const selectCertificate = (site: Site) => {
    if (!inventoryCurrent || loadEpoch.current !== evidenceEpoch || !sites.includes(site) || certWrites.current.has(site.id)) return
    const selection = { site, key: ++certKey.current, epoch: evidenceEpoch, tab }
    currentCertSelection.current = selection
    setCertSite(selection)
  }
  const closeCertificate = () => {
    if (currentCertSelection.current !== certSite) return
    currentCertSelection.current = null
    setCertSite(null)
  }
  const refreshCertificateInventory = useCallback(() => {
    if (mounted.current) void load()
  }, [load])
  const claimCertificateWrite = (site: Site) => {
    if (certWrites.current.has(site.id)) return false
    certWrites.current.add(site.id)
    setPendingCertWrites(new Set(certWrites.current))
    return true
  }
  const releaseCertificateWrite = (site: Site) => {
    certWrites.current.delete(site.id)
    setPendingCertWrites(new Set(certWrites.current))
  }
  const writeRenewal = async (site: Site, value: boolean) => {
    const current = () => inventoryCurrent && loadEpoch.current === evidenceEpoch && currentTab.current === tab
    if (!current() || currentCertSelection.current?.site.id === site.id || !claimCertificateWrite(site)) return
    try {
      await webApi.setAutoRenew(site.id, value)
      refreshCertificateInventory()
    } catch {
      if (current()) message.error('未确认自动续期设置保存。请重新读取登记记录。')
    } finally {
      releaseCertificateWrite(site)
    }
  }

  const columns: TableColumnsType<Site> = [
    {
      title: '网站',
      key: 'domains',
      render: (_, s) => (
        <Flex vertical gap={2}>
          {inventoryCurrent && certificateEvidence(s).registration !== 'unknown' ? (
            <Typography.Link href={siteUrl(s)} target="_blank" rel="noopener noreferrer" strong
              title="按登记配置打开；未核验网站 HTTPS 或可访问性">
              {s.domains[0]}
            </Typography.Link>
          ) : <Typography.Text strong>{s.domains[0]}</Typography.Text>}
          {s.domains.length > 1 && (
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {s.domains.slice(1).join(', ')}
            </Typography.Text>
          )}
        </Flex>
      ),
    },
    {
      title: '服务器',
      key: 'server',
      render: (_, s) => (
        <Space>
          <Badge status={s.online ? 'success' : 'default'} />
          {s.server_name}
        </Space>
      ),
    },
    { title: '类型', dataIndex: 'type', render: (t: Site['type']) => <Tag>{TYPE_LABEL[t] ?? t}</Tag> },
    {
      title: '目标',
      key: 'target',
      render: (_, s) => (
        <Typography.Text code style={{ fontSize: 12 }} ellipsis={{ tooltip: target(s) }}>
          {target(s)}
        </Typography.Text>
      ),
      width: 260,
    },
    { title: '证书登记', key: 'https', render: (_, s) => inventoryCurrent
      ? <CertStatus site={s} now={certificateClock} /> : <Typography.Text type="secondary">记录未确认</Typography.Text> },
    {
      title: '操作',
      key: 'actions',
      render: (_, s) => (
        <Space size={0}>
          <Tooltip title="编辑">
            <Button type="text" icon={<EditOutlined />} onClick={() => setEditing({ site: s })} />
          </Tooltip>
          <Tooltip title="SSL 证书">
            <Button type="text" icon={<LockOutlined />} disabled={!inventoryCurrent || pendingCertWrites.has(s.id)} onClick={() => selectCertificate(s)} />
          </Tooltip>
          <Tooltip title="日志">
            <Button type="text" icon={<FileTextOutlined />} onClick={() => setLogsSite(s)} />
          </Tooltip>
          <Dropdown
            menu={{
              items: [
                { key: 'live-log', label: '实时日志流 (tail -f) 与轮转', icon: <ThunderboltOutlined />, onClick: () => setLiveLogsSite(s) },
                { key: 'backup', label: '整站一键备份 / 恢复', icon: <SaveOutlined />, onClick: () => setBackupSite(s) },
                { key: 'conf', label: '查看 Nginx 配置', onClick: () => showConfig(s, 'live') },
                { key: 'revs', label: '历史版本与回滚', icon: <HistoryOutlined />, onClick: () => showConfig(s, 'revisions') },
                { type: 'divider' },
                { key: 'del', label: '删除', danger: true, icon: <DeleteOutlined />, onClick: () => remove(s) },
              ],
            }}
          >
            <Button type="text" icon={<MoreOutlined />} />
          </Dropdown>
        </Space>
      ),
    },
  ]

  // ---- certificate dashboard ----
  const certRows = inventoryCurrent ? scopedSites.map((site) => ({ site, evidence: certificateEvidence(site, certificateClock) })) : []
  const certs = certRows.filter(({ evidence }) => evidence.registration !== 'none' || evidence.operationWarning)
    .sort((a, b) => (a.evidence.dateMs ?? Infinity) - (b.evidence.dateMs ?? Infinity))
    .map(({ site }) => site)
  const registered = certRows.filter(({ evidence }) => evidence.registration === 'recorded').length
  const expiring = certRows.filter(({ evidence }) => evidence.validity === 'near').length
  const expired = certRows.filter(({ evidence }) => evidence.validity === 'expired').length
  const failing = certRows.filter(({ evidence }) => evidence.operationWarning).length
  const needsAttention = certRows.filter(({ evidence }) => evidence.operationWarning ||
    evidence.registration === 'unknown' ||
    ['near', 'expired', 'missing', 'malformed'].includes(evidence.validity)).length

  const certColumns: TableColumnsType<Site> = [
    { title: '网站', key: 'd', render: (_, s) => <Typography.Text strong>{s.domains[0]}</Typography.Text> },
    { title: '服务器', dataIndex: 'server_name' },
    { title: '登记状态', key: 's', render: (_, s) => <CertStatus site={s} now={certificateClock} /> },
    {
      title: '登记的到期时间',
      key: 'expiry',
      render: (_, s) => <span className="oh-tabular">{certificateDate(s)}</span>,
    },
    {
      title: '登记来源',
      key: 'issuer',
      render: (_, s) => certificateEvidence(s).source,
    },
    {
      title: '自动续期',
      key: 'r',
      render: (_, s) =>
        s.cert_issuer === 'letsencrypt' || s.cert_issuer === 'letsencrypt_dns01' ? (
          <Switch
            size="small"
            checked={s.cert_auto_renew}
            loading={pendingCertWrites.has(s.id)}
            onChange={(v) => void writeRenewal(s, v)}
          />
        ) : (
          <Typography.Text type="secondary">{s.cert_issuer === 'custom' ? '手动更新' : '—'}</Typography.Text>
        ),
    },
    {
      title: '',
      key: 'a',
      render: (_, s) => (
        <Button size="small" disabled={!inventoryCurrent || pendingCertWrites.has(s.id)} onClick={() => selectCertificate(s)}>
          管理
        </Button>
      ),
    },
  ]

  const envBar = (
    <Flex gap={8} wrap align="center" style={{ marginBottom: 12 }}>
      <Typography.Text type="secondary">网站环境：</Typography.Text>
      {scopedEnvs.map((e) => (
        <Tag
          key={e.server_id}
          icon={<SettingOutlined />}
          color={e.env ? 'blue' : 'default'}
          style={{ cursor: e.online ? 'pointer' : 'not-allowed', padding: '2px 8px' }}
          onClick={() => e.online && setEnvServer({ id: e.server_id, name: e.server_name })}
        >
          {e.server_name}：
          {e.env
            ? `${e.env.mode === 'docker' ? 'Nginx 容器' : '本机 Nginx'} ${e.env.nginx_version} · ${e.env.http_port}/${e.env.https_port}`
            : e.online
              ? '未配置，点击配置'
              : '离线'}
        </Tag>
      ))}
    </Flex>
  )

  const scopedCerts = scopeServerId === 'all' ? certs : certs.filter((s) => s.server_id === scopeServerId)

  return (
    <Flex vertical gap={14}>
      <PageHeader
        title="网站与 SSL 证书"
        badge={
          <StatusPill
            tone={ready.length > 0 ? 'ok' : 'warn'}
            label={ready.length > 0 ? `${ready.length} 台主机已配置 Nginx` : '尚未配置 Web 环境'}
            tooltip="证书状态来自平台登记；网站链接按登记配置打开。"
          />
        }
        subtitle="Nginx 站点管理（静态 / 反代 / PHP / 托管应用 / 跳转）、伪静态限流防盗链、配置版本回滚与 DNS-01 通配符证书"
        extra={
          <Space>
            <Button icon={<ReloadOutlined />} onClick={() => { void load(); void loadDNSCreds() }} />
            <Button
              type="primary"
              icon={<PlusOutlined />}
              disabled={ready.length === 0}
              onClick={() => setEditing({ site: null })}
            >
              添加网站
            </Button>
          </Space>
        }
      />
      <Card size="small" styles={{ body: { paddingTop: 4 } }}>
        <Tabs
          activeKey={tab}
          onChange={(t) => {
            closeCertificate()
            currentTab.current = t
            setParams({ tab: t }, { replace: true })
          }}
          items={[
            {
              key: 'sites',
              label: `网站 · 平台托管 ${scopedSites.length} / 本机发现 ${discovery.count}`,
              children: (
                <Flex vertical gap={16}>
                  {envBar}
                  <Typography.Title level={5} style={{ margin: 0 }}>平台托管</Typography.Title>
                  {ready.length === 0 && !loading ? (
                    <Empty description="先点击上方的服务器，配置网站环境（只需一次）" />
                  ) : (
                    <Table
                      rowKey="id"
                      size="small"
                      loading={loading}
                      columns={columns}
                      dataSource={scopedSites}
                      pagination={{ pageSize: 50, hideOnSinglePage: true }}
                      scroll={{ x: 'max-content' }}
                      locale={{ emptyText: '还没有网站，点击右上角「添加网站」' }}
                    />
                  )}
                  <NginxDiscoveryPanel key={discovery.scopeKey} discovery={discovery} now={certificateClock} />
                </Flex>
              ),
            },
            {
              key: 'certs',
              label: (
                <Badge count={needsAttention} size="small" offset={[8, 0]}>
                  证书
                </Badge>
              ),
              children: (
                <Flex vertical gap={14}>
                  <Row gutter={[14, 14]}>
                    <Col xs={12} md={6}>
                      <Card size="small">
                        <Statistic className="oh-tabular" title="已登记证书" value={inventoryCurrent ? registered : '—'} />
                      </Card>
                    </Col>
                    <Col xs={12} md={6}>
                      <Card size="small">
                        <Statistic className="oh-tabular" title="30 天内将到" value={inventoryCurrent ? expiring : '—'} />
                      </Card>
                    </Col>
                    <Col xs={12} md={6}>
                      <Card size="small">
                        <Statistic className="oh-tabular" title="已过期" value={inventoryCurrent ? expired : '—'} />
                      </Card>
                    </Col>
                    <Col xs={12} md={6}>
                      <Card size="small">
                        <Statistic className="oh-tabular" title="异常记录" value={inventoryCurrent ? failing : '—'} />
                      </Card>
                    </Col>
                  </Row>
                  <Flex justify="end">
                    <Button icon={<CloudSyncOutlined />} onClick={() => setCertSyncOpen(true)}>
                      线上 TLS 握手巡检与跨机同步 (EE)
                    </Button>
                  </Flex>
                  <Table
                    rowKey="id"
                    size="small"
                    loading={loading}
                    columns={certColumns}
                    dataSource={scopedCerts}
                    pagination={false}
                    scroll={{ x: 'max-content' }}
                    locale={{ emptyText: inventoryCurrent ? '未记录网站证书或证书操作异常' : loading ? '正在读取证书登记' : '未能确认登记记录，请刷新' }}
                  />
                  <NginxDiscoveryCertificates discovery={discovery} now={certificateClock} />
                </Flex>
              ),
            },
            {
              key: 'dns',
              label: `DNS 凭据 (${dnsCreds.length})`,
              children: (
                <Flex vertical gap={12}>
                  <Flex justify="space-between" align="center" wrap="wrap" gap={8}>
                    <Typography.Text type="secondary">
                      用于 Let's Encrypt DNS-01 通配符证书（*.example.com）自动签发与续期；密钥静态加密存储，从不明文回显。
                    </Typography.Text>
                    <Button type="primary" size="small" icon={<PlusOutlined />} onClick={openCreateDNS}>
                      新增 DNS 凭据
                    </Button>
                  </Flex>
                  <Table<DNSCredential>
                    rowKey="id"
                    size="small"
                    loading={dnsLoading}
                    pagination={false}
                    scroll={{ x: 'max-content' }}
                    dataSource={dnsCreds}
                    locale={{ emptyText: '暂无 DNS 凭据，点击右上角「新增 DNS 凭据」以启用 DNS-01 通配符证书' }}
                    columns={[
                      {
                        title: '名称',
                        dataIndex: 'name',
                        render: (n: string) => (
                          <Space>
                            <CloudOutlined style={{ color: 'var(--oh-brand)' }} />
                            <strong>{n}</strong>
                          </Space>
                        ),
                      },
                      {
                        title: 'DNS 服务商',
                        dataIndex: 'provider',
                        width: 150,
                        render: (p: DNSProviderType) => <Tag>{DNS_PROVIDER_LABEL[p] ?? p}</Tag>,
                      },
                      {
                        title: '凭据摘要',
                        key: 'hint',
                        render: (_, c) => (
                          <Flex align="center" gap={8}>
                            <span className="oh-mono" style={{ fontSize: 12 }}>{c.credential_hint || '已加密'}</span>
                            <span style={{ fontSize: 11.5, color: 'var(--oh-text-muted)' }}>
                              ({(c.configured_fields ?? []).join(', ')})
                            </span>
                          </Flex>
                        ),
                      },
                      {
                        title: '更新时间',
                        dataIndex: 'updated_at',
                        width: 155,
                        render: (ts: number) => (
                          <span className="oh-mono oh-tabular">{ts ? dayjs.unix(ts).format('MM-DD HH:mm') : '—'}</span>
                        ),
                      },
                      {
                        title: '操作',
                        key: 'act',
                        width: 130,
                        render: (_, c) => (
                          <Space size={4}>
                            <Button size="small" type="link" onClick={() => openEditDNS(c)}>编辑</Button>
                            <Button size="small" type="link" danger onClick={() => setDeletingDns(c)}>删除</Button>
                          </Space>
                        ),
                      },
                    ]}
                  />
                </Flex>
              ),
            },
          ]}
        />

      {scopeCurrent && <>
      <SiteFormModal
        open={editing !== null}
        site={editing?.site ?? null}
        currentSite={sitesKnown && !loading && editing?.site ? sites.find(s => s.id === editing.site?.id) ?? null : null}
        envs={scopedEnvs}
        scopeServerId={scopeServerId}
        key={scopeServerId}
        onClose={(saved) => {
          setEditing(null)
          if (saved) load()
        }}
      />
      {certSite && certViewCurrent && <CertModal
        key={certSite.key}
        site={certSite.site}
        isCurrent={isCurrentCert}
        claimWrite={() => isCurrentCert() && claimCertificateWrite(certSite.site)}
        releaseWrite={() => releaseCertificateWrite(certSite.site)}
        onClose={closeCertificate}
        refreshInventory={refreshCertificateInventory}
        onStart={(next) => { setJob(next) }}
      />}
      {certSite && certSite.tab === tab && !certViewCurrent && (
        <Modal open title="网站证书登记与操作" onCancel={() => closeCertificate()} footer={null}>
          <Typography.Text>网站登记记录已失效。请关闭并在成功读取网站列表后重新打开。</Typography.Text>
        </Modal>
      )}
      <LogsModal key={scopeServerId} site={logsSite} onClose={() => setLogsSite(null)} />
      <SiteLiveLogsDrawer key={scopeServerId} site={liveLogsSite} onClose={() => setLiveLogsSite(null)} />
      <SiteFullBackupModal key={scopeServerId} site={backupSite} onClose={() => setBackupSite(null)} />
      <CertInspectAndSyncDrawer key={scopeServerId} open={certSyncOpen} sites={scopedSites} onClose={() => setCertSyncOpen(false)} />
      <SiteConfigModal key={scopeServerId}
        site={configModal?.site ?? null}
        initialView={configModal?.initialView}
        onClose={() => setConfigModal(null)}
      />
      <EnvSetupModal scopeServerId={scopeServerId} server={envServer} onClose={() => setEnvServer(null)} onStart={setJob} />
      </>}
      <StreamOutput
        job={job}
        onClose={() => {
          setJob(null)
          load()
        }}
      />

      <Modal
        open={dnsModalOpen}
        title={editingDns ? `编辑 DNS 凭据 · ${editingDns.name}` : '新增 DNS 凭据（用于 DNS-01 通配符证书）'}
        onCancel={() => setDnsModalOpen(false)}
        onOk={() => void submitDNS()}
        confirmLoading={dnsSaving}
        okText="加密保存"
        destroyOnHidden
      >
        <Form form={dnsForm} layout="vertical">
          <Form.Item name="name" label="凭据名称" rules={[{ required: true, message: '请输入凭据名称' }]}>
            <Input placeholder="生产主域名阿里云 DNS" />
          </Form.Item>
          <Form.Item name="provider" label="DNS 服务商" rules={[{ required: true }]}>
            <Select
              disabled={Boolean(editingDns)}
              options={[
                { value: 'aliyun', label: '阿里云 DNS (Alidns)' },
                { value: 'dnspod', label: '腾讯云 DNSPod' },
                { value: 'cloudflare', label: 'Cloudflare' },
              ]}
            />
          </Form.Item>
          {dnsProvider === 'aliyun' && (
            <>
              <Form.Item name="access_key_id" label="AccessKey ID" rules={editingDns ? [] : [{ required: true, message: '请填写 AccessKey ID' }]}>
                <Input className="oh-mono" placeholder={editingDns ? '留空保持不变' : 'LTAI5t...'} />
              </Form.Item>
              <Form.Item name="access_key_secret" label="AccessKey Secret" rules={editingDns ? [] : [{ required: true, message: '请填写 AccessKey Secret' }]}>
                <Input.Password className="oh-mono" placeholder={editingDns ? '留空保持不变' : '请输入密钥'} />
              </Form.Item>
            </>
          )}
          {dnsProvider === 'dnspod' && (
            <>
              <Form.Item name="secret_id" label="SecretId" rules={editingDns ? [] : [{ required: true, message: '请填写 SecretId' }]}>
                <Input className="oh-mono" placeholder={editingDns ? '留空保持不变' : 'AKID...'} />
              </Form.Item>
              <Form.Item name="secret_key" label="SecretKey" rules={editingDns ? [] : [{ required: true, message: '请填写 SecretKey' }]}>
                <Input.Password className="oh-mono" placeholder={editingDns ? '留空保持不变' : '请输入密钥'} />
              </Form.Item>
            </>
          )}
          {dnsProvider === 'cloudflare' && (
            <Form.Item name="api_token" label="Cloudflare API Token (Zone:DNS:Edit)" rules={editingDns ? [] : [{ required: true, message: '请填写 API Token' }]}>
              <Input.Password className="oh-mono" placeholder={editingDns ? '留空保持不变' : '请输入 API Token'} />
            </Form.Item>
          )}
        </Form>
      </Modal>

      <DangerConfirmModal
        open={deletingDns !== null}
        title={`删除 DNS 凭据 ${deletingDns?.name ?? ''}？`}
        impact="删除后，绑定此凭据的 DNS-01 通配符证书将无法自动续期，需要重新绑定其他凭据。"
        okText="确认删除"
        onCancel={() => setDeletingDns(null)}
        onConfirm={async () => {
          if (!deletingDns) return
          await wave2Api.deleteDNSCredential(deletingDns.id)
          message.success(`已删除 DNS 凭据 ${deletingDns.name}`)
          setDeletingDns(null)
          await loadDNSCreds()
        }}
      />
      </Card>
    </Flex>
  )
}
