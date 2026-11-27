import { editionBadge } from '../editionBadge.mjs'
import { useCallback, useEffect, useState } from 'react'
import { useSearchParams } from 'react-router'
import {
  App,
  Button,
  Card,
  Col,
  Flex,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Row,
  Segmented,
  Select,
  Switch,
  Table,
  Tabs,
  Tooltip,
  Typography,
} from 'antd'
import {
  CopyOutlined,
  CrownOutlined,
  DeleteOutlined,
  KeyOutlined,
  LaptopOutlined,
  LogoutOutlined,
  MoonOutlined,
  PlusOutlined,
  ReloadOutlined,
  SafetyOutlined,
  SunOutlined,
} from '@ant-design/icons'
import dayjs from 'dayjs'

import { api, type User } from '../api'
import ChangePasswordModal from '../components/ChangePasswordModal'
import DangerConfirmModal from '../components/common/DangerConfirmModal'
import EEFeaturePreview from '../components/common/EEFeaturePreview'
import FieldHint from '../components/common/FieldHint'
import IncidentBanner from '../components/common/IncidentBanner'
import PageHeader from '../components/common/PageHeader'
import StatusPill from '../components/common/StatusPill'
import SystemUpgradePanel from '../components/settings/SystemUpgradePanel'
import { useCapabilities } from '../contexts/CapabilitiesContext'
import { formatQuotaLimit, isQuotaExceededError, isUnlimitedLimit } from '../services/capabilities'
import {
  wave1Api,
  type MFASetupResult,
  type PanelSecuritySettings,
  type PanelUser,
  type UserSession,
} from '../services/wave1Api'
import { wave2Api, type SystemSettingsRecord } from '../services/wave2Api'
import { useOpsHubTheme, type ThemePreference } from '../theme/ThemeProvider'

function formatVersion(ver?: string): string {
  const clean = (ver || '').trim()
  if (!clean) return 'v0.0.0'
  return clean.startsWith('v') || clean.startsWith('V') ? `v${clean.slice(1)}` : `v${clean}`
}

const CE_EE_MATRIX = [
  { key: 'hosts', item: '纳管 Linux 主机上限', ce: '3 台免费（存量永不锁死）', ee: '无限制 / 按授权扩容' },
  { key: 'seats', item: '管理员席位', ce: '1 个管理员席位（单人版）', ee: '多团队席位 + 组织隔离' },
  { key: 'sec', item: '安全底线（2FA / IP 白名单 / 安全入口 / mTLS）', ce: '完整包含', ee: '完整包含' },
  { key: 'ops', item: '多语言运行环境 / 网站 / 数据库 / 容器 / 备份 / 计划任务', ce: '完整包含', ee: '完整包含' },
  { key: 'audit', item: '审计日志多维筛选与 CSV/JSON 导出', ce: '完整包含', ee: '完整包含 + SIEM 转发' },
  { key: 'gov', item: '多组织 RBAC / 双人变更审批流 / 终端录像', ce: '—', ee: '✦ EE 专属解锁' },
  { key: 'waf', item: 'Nginx WAF 防篡改 / OIDC & LDAP SSO / 高可用主控', ce: '—', ee: '✦ EE 专属解锁' },
]

const ROLE_LABELS: Record<string, string> = {
  owner: '所有者 (owner)',
  admin: '管理员 (admin)',
  operator: '运维员 (operator)',
  viewer: '只读成员 (viewer)',
}

export default function SettingsPage() {
  const { message } = App.useApp()
  const [params, setParams] = useSearchParams()
  const tab = params.get('tab') || 'general'
  const { preference, setPreference } = useOpsHubTheme()
  const { capabilities, isFallback, seatsAtLimit, refresh } = useCapabilities()

  const [me, setMe] = useState<User | null>(null)
  const [systemSettings, setSystemSettings] = useState<SystemSettingsRecord | null>(null)
  const [generalSaving, setGeneralSaving] = useState(false)
  const [securityConfig, setSecurityConfig] = useState<PanelSecuritySettings | null>(null)
  const [securitySaving, setSecuritySaving] = useState(false)

  const [users, setUsers] = useState<PanelUser[]>([])
  const [usersLoading, setUsersLoading] = useState(false)
  const [userModalOpen, setUserModalOpen] = useState(false)
  const [editingUser, setEditingUser] = useState<PanelUser | null>(null)
  const [userSaving, setUserSaving] = useState(false)
  const [deletingUser, setDeletingUser] = useState<PanelUser | null>(null)
  const [userForm] = Form.useForm()

  const [sessions, setSessions] = useState<UserSession[]>([])
  const [sessionsLoading, setSessionsLoading] = useState(false)

  const [mfaSetupData, setMfaSetupData] = useState<MFASetupResult | null>(null)
  const [mfaCode, setMfaCode] = useState('')
  const [mfaSubmitting, setMfaSubmitting] = useState(false)
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null)
  const [mfaDisableOpen, setMfaDisableOpen] = useState(false)
  const [mfaDisableForm] = Form.useForm()

  const [pwOpen, setPwOpen] = useState(false)
  const [licenseText, setLicenseText] = useState('')
  const [importing, setImporting] = useState(false)
  const [deleteLicenseOpen, setDeleteLicenseOpen] = useState(false)

  const [generalForm] = Form.useForm()
  const [securityForm] = Form.useForm()

  const loadMe = useCallback(async () => {
    try {
      const u = await api.me()
      setMe(u)
    } catch {
      // handled globally
    }
  }, [])

  const loadUsers = useCallback(async () => {
    setUsersLoading(true)
    try {
      const res = await wave1Api.listUsers()
      setUsers(Array.isArray(res.users) ? res.users : [])
    } catch {
      // non-admin roles may not have users:read
    } finally {
      setUsersLoading(false)
    }
  }, [])

  const loadSessions = useCallback(async () => {
    setSessionsLoading(true)
    try {
      const res = await wave1Api.listSessions()
      setSessions(Array.isArray(res.sessions) ? res.sessions : [])
    } catch {
      // ignore
    } finally {
      setSessionsLoading(false)
    }
  }, [])

  const loadSecurity = useCallback(async () => {
    try {
      const sec = await wave1Api.getSecuritySettings()
      setSecurityConfig(sec)
      securityForm.setFieldsValue({
        entry_path: sec.entry_path || '',
        ip_allowlist_text: (sec.ip_allowlist ?? []).join('\n'),
        require_mfa: Boolean(sec.require_mfa),
        session_ttl_hours: Math.max(1, Math.round((sec.session_ttl_seconds || 86400) / 3600)),
      })
    } catch {
      // ignore if user lacks permission
    }
  }, [securityForm])

  const loadSystemSettings = useCallback(async () => {
    try {
      const cfg = await wave2Api.getSystemSettings()
      setSystemSettings(cfg)
      generalForm.setFieldsValue({
        panel_name: cfg.panel_name,
        timezone: cfg.timezone,
        language: cfg.language,
        default_theme: cfg.default_theme,
        metrics_retention_days: cfg.metrics_retention_days,
        audit_retention_days: cfg.audit_retention_days,
        check_updates_enabled: Boolean(cfg.check_updates_enabled),
      })
    } catch {
      // handled globally
    }
  }, [generalForm])

  useEffect(() => {
    void loadMe()
    void loadSystemSettings()
    void loadSecurity()
    void loadUsers()
    void loadSessions()
  }, [loadMe, loadSystemSettings, loadSecurity, loadUsers, loadSessions])

  const saveGeneral = async () => {
    const v = await generalForm.validateFields([
      'panel_name',
      'timezone',
      'language',
      'default_theme',
      'metrics_retention_days',
      'audit_retention_days',
      'check_updates_enabled',
    ])
    setGeneralSaving(true)
    try {
      const updated = await wave2Api.updateSystemSettings({
        panel_name: String(v.panel_name ?? '').trim(),
        timezone: String(v.timezone ?? '').trim(),
        language: String(v.language ?? 'zh-CN').trim(),
        default_theme: v.default_theme,
        metrics_retention_days: Number(v.metrics_retention_days),
        audit_retention_days: Number(v.audit_retention_days),
        check_updates_enabled: Boolean(v.check_updates_enabled),
      })
      setSystemSettings(updated)
      if (updated.default_theme) {
        setPreference(updated.default_theme)
      }
      await refresh()
      message.success('系统基础设置已保存并同步生效')
    } catch {
      // handled globally
    } finally {
      setGeneralSaving(false)
    }
  }

  const handleToggleCheckUpdates = async (enabled: boolean) => {
    setGeneralSaving(true)
    try {
      const base = systemSettings
      const updated = await wave2Api.updateSystemSettings({
        panel_name: base?.panel_name || 'OpsHub',
        timezone: base?.timezone || 'Asia/Shanghai',
        language: base?.language || 'zh-CN',
        default_theme: base?.default_theme || preference,
        metrics_retention_days: base?.metrics_retention_days || 30,
        audit_retention_days: base?.audit_retention_days || 90,
        check_updates_enabled: enabled,
      })
      setSystemSettings(updated)
      generalForm.setFieldValue('check_updates_enabled', Boolean(updated.check_updates_enabled))
      message.success(enabled ? '已开启自动检查新版本（仅只读检测）' : '已关闭自动检查新版本')
    } catch {
      // handled globally
    } finally {
      setGeneralSaving(false)
    }
  }

  const saveSecurity = async () => {
    const v = securityForm.getFieldsValue(['entry_path', 'ip_allowlist_text', 'require_mfa', 'session_ttl_hours'])
    const ip_allowlist = String(v.ip_allowlist_text ?? '')
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean)
    const ttlHours = Number(v.session_ttl_hours) || 24
    setSecuritySaving(true)
    try {
      const updated = await wave1Api.updateSecuritySettings({
        entry_path: String(v.entry_path ?? '').trim(),
        ip_allowlist,
        require_mfa: Boolean(v.require_mfa),
        session_ttl_seconds: Math.max(300, Math.round(ttlHours * 3600)),
      })
      setSecurityConfig(updated)
      message.success('面板安全加固配置已保存并立即生效')
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setSecuritySaving(false)
    }
  }

  const openCreateUser = () => {
    setEditingUser(null)
    userForm.resetFields()
    userForm.setFieldsValue({
      role: seatsAtLimit ? 'operator' : 'admin',
      status: 'active',
    })
    setUserModalOpen(true)
  }

  const openEditUser = (u: PanelUser) => {
    setEditingUser(u)
    userForm.setFieldsValue({
      username: u.username,
      display_name: u.display_name,
      email: u.email,
      role: u.role,
      status: u.status,
      password: '',
    })
    setUserModalOpen(true)
  }

  const submitUser = async () => {
    const v = await userForm.validateFields()
    setUserSaving(true)
    try {
      if (editingUser) {
        await wave1Api.updateUser(editingUser.id, {
          display_name: v.display_name?.trim() ?? '',
          email: v.email?.trim() ?? '',
          role: v.role,
          status: v.status,
          password: v.password?.trim() || undefined,
        })
        message.success(`已更新成员 ${editingUser.username}`)
      } else {
        await wave1Api.createUser({
          username: v.username.trim(),
          display_name: v.display_name?.trim() || undefined,
          email: v.email?.trim() || undefined,
          password: v.password,
          role: v.role,
          status: v.status,
        })
        message.success(`已创建成员 ${v.username.trim()}`)
      }
      setUserModalOpen(false)
      await Promise.all([loadUsers(), refresh()])
    } catch (e) {
      if (isQuotaExceededError(e)) {
        setUserModalOpen(false)
        return
      }
      message.error((e as Error).message)
    } finally {
      setUserSaving(false)
    }
  }

  const confirmDeleteUser = async () => {
    if (!deletingUser) return
    try {
      await wave1Api.deleteUser(deletingUser.id)
      message.success(`已删除成员 ${deletingUser.username}`)
      setDeletingUser(null)
      await Promise.all([loadUsers(), refresh()])
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const startMfaSetup = async () => {
    try {
      const setup = await wave1Api.mfaSetup()
      setMfaSetupData(setup)
      setMfaCode('')
      setRecoveryCodes(null)
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const verifyMfaSetup = async () => {
    const code = mfaCode.trim()
    if (!code) {
      message.warning('请输入身份验证器中的 6 位动态验证码')
      return
    }
    setMfaSubmitting(true)
    try {
      const res = await wave1Api.mfaVerify(code)
      setRecoveryCodes(res.recovery_codes ?? [])
      message.success('TOTP 双因素认证已启用，请妥善保存一次性恢复码')
      await Promise.all([loadMe(), loadUsers()])
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setMfaSubmitting(false)
    }
  }

  const submitMfaDisable = async () => {
    const v = await mfaDisableForm.validateFields()
    setMfaSubmitting(true)
    try {
      await wave1Api.mfaDisable(v.password, v.code.trim())
      message.success('已停用 TOTP 双因素认证')
      setMfaDisableOpen(false)
      mfaDisableForm.resetFields()
      await Promise.all([loadMe(), loadUsers()])
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setMfaSubmitting(false)
    }
  }

  const revokeSession = async (id: string) => {
    try {
      await wave1Api.revokeSession(id)
      message.success('已强制下线该会话')
      await loadSessions()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const handleImportLicense = async () => {
    if (!licenseText.trim()) {
      message.warning('请粘贴离线 License 文本内容')
      return
    }
    setImporting(true)
    try {
      await wave1Api.installLicense(licenseText.trim())
      message.success('EE License 验签通过并已激活')
      setLicenseText('')
      await refresh()
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setImporting(false)
    }
  }

  const handleDeleteLicense = async () => {
    try {
      await wave1Api.deleteLicense()
      message.success('已移除当前 License，已切换回 CE 社区版能力视图')
      setDeleteLicenseOpen(false)
      await refresh()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const copyText = (text: string, label: string) => {
    void navigator.clipboard?.writeText(text).then(
      () => message.success(`已复制${label}`),
      () => message.warning('浏览器未授权剪贴板访问，请手动复制'),
    )
  }

  const isEE = capabilities.edition === 'ee'
  const badge = editionBadge(capabilities.edition, capabilities.build_edition)
  const hosts = capabilities.quotas.managed_hosts
  const seats = capabilities.quotas.admin_seats
  const hostsUnlimited = isUnlimitedLimit(hosts.limit)
  const seatsUnlimited = isUnlimitedLimit(seats.limit)
  const hostPct = hostsUnlimited ? 20 : hosts.limit > 0 ? Math.min(100, Math.round((hosts.used / hosts.limit) * 100)) : 100
  const seatPct = seatsUnlimited ? 15 : seats.limit > 0 ? Math.min(100, Math.round((seats.used / seats.limit) * 100)) : 100
  const mfaEnabled = Boolean(me?.mfa_enabled ?? me?.totp_enabled)

  const licenseStatusLabel: Record<typeof capabilities.license.status, string> = {
    community: 'CE 社区单人版',
    active: '✦ EE 企业版已激活',
    grace: 'EE 授权宽限期',
    expired: 'EE 授权已过期',
    invalid: '授权无效（已降级 CE）',
  }

  return (
    <Flex vertical gap={14}>
      <PageHeader
        title="系统设置与版本授权"
        badge={
          <StatusPill
            tone={badge.tone}
            label={badge.unlicensed ? badge.label : isEE ? '✦ 企业版 EE' : '社区版 CE'}
            tooltip={
              isFallback
                ? '当前由前端默认 CE 能力契约驱动（后端 /api/system/capabilities 尚未上线时自动降级）'
                : badge.unlicensed ? badge.hint : '实时读取自 GET /api/system/capabilities'
            }
          />
        }
        subtitle="外观主题、多成员账号与 TOTP 2FA、在线会话、安全入口与 IP 白名单、Ed25519 离线 License 授权"
      />

      <Card size="small" styles={{ body: { paddingTop: 4 } }}>
        <Tabs
          activeKey={tab}
          onChange={(k) => setParams({ tab: k }, { replace: true })}
          items={[
            {
              key: 'general',
              label: '基础设置',
              children: (
                <Row gutter={[16, 16]}>
                  <Col xs={24} lg={12}>
                    <Card size="small" title="外观主题（立即生效）">
                      <Flex vertical gap={12}>
                        <Segmented
                          value={preference}
                          onChange={(v) => setPreference(v as ThemePreference)}
                          options={[
                            { value: 'dark', icon: <MoonOutlined />, label: '深石板暗色（默认）' },
                            { value: 'light', icon: <SunOutlined />, label: '冰川云浅色' },
                            { value: 'system', icon: <LaptopOutlined />, label: '跟随系统' },
                          ]}
                        />
                        <FieldHint>全站卡片、图表、终端与编辑器均自动同步深浅主题，偏好保存在本地。</FieldHint>
                      </Flex>
                    </Card>
                  </Col>

                  <Col xs={24} lg={12}>
                    <Card
                      size="small"
                      title="控制台基础参数"
                      extra={
                        <StatusPill
                          tone={systemSettings ? 'ok' : 'neutral'}
                          label={systemSettings ? `已同步 r${systemSettings.revision}` : '读取中'}
                          mono
                        />
                      }
                    >
                      <Form form={generalForm} layout="vertical">
                        <Form.Item
                          name="panel_name"
                          label="控制台名称"
                          rules={[{ required: true, message: '请输入控制台名称' }]}
                        >
                          <Input placeholder="OpsHub" />
                        </Form.Item>
                        <Flex gap={12} wrap="wrap">
                          <Form.Item name="timezone" label="默认时区" style={{ flex: 1, minWidth: 160 }}>
                            <Input className="oh-mono" placeholder="Asia/Shanghai" />
                          </Form.Item>
                          <Form.Item name="language" label="界面语言" style={{ width: 140 }}>
                            <Select
                              options={[
                                { value: 'zh-CN', label: '简体中文' },
                                { value: 'en-US', label: 'English' },
                              ]}
                            />
                          </Form.Item>
                          <Form.Item name="default_theme" label="默认主题" style={{ width: 140 }}>
                            <Select
                              options={[
                                { value: 'dark', label: '深色' },
                                { value: 'light', label: '浅色' },
                                { value: 'system', label: '跟随系统' },
                              ]}
                            />
                          </Form.Item>
                        </Flex>
                        <Flex gap={12} wrap="wrap">
                          <Form.Item
                            name="metrics_retention_days"
                            label="监控指标保留（天）"
                            style={{ flex: 1, minWidth: 140 }}
                          >
                            <InputNumber min={1} max={365} style={{ width: '100%' }} />
                          </Form.Item>
                          <Form.Item
                            name="audit_retention_days"
                            label="审计日志保留（天）"
                            style={{ flex: 1, minWidth: 140 }}
                          >
                            <InputNumber min={7} max={3650} style={{ width: '100%' }} />
                          </Form.Item>
                        </Flex>
                        <Form.Item name="check_updates_enabled" label="自动检查版本更新" valuePropName="checked">
                          <Switch />
                        </Form.Item>
                        <Button type="primary" loading={generalSaving} onClick={() => void saveGeneral()}>
                          保存基础设置
                        </Button>
                      </Form>
                    </Card>
                  </Col>
                </Row>
              ),
            },
            {
              key: 'security',
              label: '账号与安全',
              children: (
                <Flex vertical gap={16}>
                  <Row gutter={[16, 16]}>
                    <Col xs={24} lg={12}>
                      <Card size="small" title="当前账号安全与 2FA">
                        <Flex vertical gap={14}>
                          <Flex justify="space-between" align="center" gap={8}>
                            <div>
                              <div style={{ fontWeight: 600 }}>管理员登录密码</div>
                              <FieldHint>当前账号：{me?.username || '—'} · 随时可修改登录密码</FieldHint>
                            </div>
                            <Button icon={<KeyOutlined />} onClick={() => setPwOpen(true)}>
                              修改密码
                            </Button>
                          </Flex>

                          <Flex justify="space-between" align="center" gap={8}>
                            <div>
                              <div style={{ fontWeight: 600 }}>TOTP 双因素认证 (2FA)</div>
                              <FieldHint>CE 完整包含，绑定身份验证器与一次性恢复码</FieldHint>
                            </div>
                            <Flex align="center" gap={8}>
                              <StatusPill tone={mfaEnabled ? 'ok' : 'neutral'} label={mfaEnabled ? '已开启 2FA' : '未开启'} />
                              {mfaEnabled ? (
                                <Button size="small" danger onClick={() => setMfaDisableOpen(true)}>
                                  停用 2FA
                                </Button>
                              ) : (
                                <Button size="small" type="primary" icon={<SafetyOutlined />} onClick={() => void startMfaSetup()}>
                                  开启 2FA
                                </Button>
                              )}
                            </Flex>
                          </Flex>

                          <Flex justify="space-between" align="center" gap={8}>
                            <div>
                              <div style={{ fontWeight: 600 }}>管理席位用量</div>
                              <FieldHint>CE 免费 1 个管理员席位；超限不锁死存量管理员运维</FieldHint>
                            </div>
                            <StatusPill
                              tone={seatsAtLimit ? 'warn' : 'ok'}
                              label={`${seats.used} / ${formatQuotaLimit(seats.limit)} 席`}
                              mono
                            />
                          </Flex>
                        </Flex>
                      </Card>
                    </Col>

                    <Col xs={24} lg={12}>
                      <Card
                        size="small"
                        title="面板安全入口、IP 白名单与会话策略"
                        extra={
                          <StatusPill
                            tone={securityConfig ? 'ok' : 'neutral'}
                            label={securityConfig ? `版本 r${securityConfig.revision}` : '只读'}
                          />
                        }
                      >
                        <Form form={securityForm} layout="vertical">
                          <Form.Item name="entry_path" label="自定义安全入口路径">
                            <Input className="oh-mono" placeholder="/ops-8f3k（留空则不限制）" />
                          </Form.Item>
                          <Form.Item name="ip_allowlist_text" label="访问 IP 白名单（每行一个 IP / CIDR）">
                            <Input.TextArea
                              rows={3}
                              className="oh-mono"
                              placeholder={'10.0.0.0/8\n192.168.1.0/24'}
                            />
                          </Form.Item>
                          <Flex gap={16} wrap="wrap" align="center">
                            <Form.Item name="require_mfa" label="强制管理员启用 2FA" valuePropName="checked" style={{ marginBottom: 12 }}>
                              <Switch />
                            </Form.Item>
                            <Form.Item name="session_ttl_hours" label="会话有效期（小时）" style={{ width: 160, marginBottom: 12 }}>
                              <InputNumber min={1} max={720} style={{ width: '100%' }} />
                            </Form.Item>
                          </Flex>
                          <Flex justify="space-between" align="center" wrap="wrap" gap={8}>
                            <FieldHint>后端自动校验当前来源 IP，防止白名单误锁。</FieldHint>
                            <Button type="primary" loading={securitySaving} onClick={() => void saveSecurity()}>
                              保存安全配置
                            </Button>
                          </Flex>
                        </Form>
                      </Card>
                    </Col>
                  </Row>

                  <Card
                    size="small"
                    title="多成员与管理员账号"
                    extra={
                      <Flex gap={8}>
                        <Button size="small" icon={<ReloadOutlined />} loading={usersLoading} onClick={() => void loadUsers()} />
                        <Button size="small" type="primary" icon={<PlusOutlined />} onClick={openCreateUser}>
                          新增成员
                        </Button>
                      </Flex>
                    }
                  >
                    <Table<PanelUser>
                      rowKey="id"
                      size="small"
                      loading={usersLoading}
                      pagination={false}
                      scroll={{ x: 760 }}
                      dataSource={users}
                      locale={{ emptyText: '暂无成员列表或当前角色无读取权限' }}
                      columns={[
                        {
                          title: '账号',
                          key: 'username',
                          render: (_, u) => (
                            <Flex vertical gap={1}>
                              <strong>{u.username}</strong>
                              {(u.display_name || u.email) && (
                                <span style={{ fontSize: 11.5, color: 'var(--oh-text-muted)' }}>
                                  {[u.display_name, u.email].filter(Boolean).join(' · ')}
                                </span>
                              )}
                            </Flex>
                          ),
                        },
                        {
                          title: '角色',
                          dataIndex: 'role',
                          width: 155,
                          render: (role: string) => (
                            <StatusPill
                              tone={role === 'owner' ? 'ee' : role === 'admin' ? 'brand' : 'neutral'}
                              dot={false}
                              label={ROLE_LABELS[role] ?? role}
                            />
                          ),
                        },
                        {
                          title: '状态',
                          dataIndex: 'status',
                          width: 100,
                          render: (st: string) => (
                            <StatusPill tone={st === 'active' ? 'ok' : 'err'} label={st === 'active' ? '正常' : st} />
                          ),
                        },
                        {
                          title: '2FA',
                          dataIndex: 'mfa_enabled',
                          width: 95,
                          render: (on: boolean) => <StatusPill tone={on ? 'ok' : 'neutral'} dot={false} label={on ? '已启用' : '未启用'} />,
                        },
                        {
                          title: '最近登录',
                          key: 'last',
                          width: 195,
                          render: (_, u) =>
                            u.last_login_at ? (
                              <span className="oh-mono oh-tabular" style={{ fontSize: 12 }}>
                                {dayjs.unix(u.last_login_at).format('MM-DD HH:mm')}
                                {u.last_login_ip ? ` · ${u.last_login_ip}` : ''}
                              </span>
                            ) : (
                              '—'
                            ),
                        },
                        {
                          title: '操作',
                          key: 'act',
                          width: 130,
                          render: (_, u) => (
                            <Flex gap={4}>
                              <Button size="small" type="link" onClick={() => openEditUser(u)}>
                                编辑
                              </Button>
                              <Button
                                size="small"
                                type="link"
                                danger
                                disabled={u.id === me?.id}
                                onClick={() => setDeletingUser(u)}
                              >
                                删除
                              </Button>
                            </Flex>
                          ),
                        },
                      ]}
                    />
                  </Card>

                  <Card
                    size="small"
                    title="在线登录会话管理"
                    extra={
                      <Button size="small" icon={<ReloadOutlined />} loading={sessionsLoading} onClick={() => void loadSessions()}>
                        刷新会话
                      </Button>
                    }
                  >
                    <Table<UserSession>
                      rowKey="id"
                      size="small"
                      loading={sessionsLoading}
                      pagination={false}
                      scroll={{ x: 760 }}
                      dataSource={sessions}
                      locale={{ emptyText: '暂无活跃会话记录' }}
                      columns={[
                        {
                          title: '来源 IP',
                          key: 'ip',
                          width: 170,
                          render: (_, s) => (
                            <Flex align="center" gap={6}>
                              <span className="oh-mono">{s.client_ip || '—'}</span>
                              {s.is_current && <StatusPill tone="brand" dot={false} label="当前会话" />}
                            </Flex>
                          ),
                        },
                        {
                          title: '客户端 User-Agent',
                          dataIndex: 'user_agent',
                          ellipsis: true,
                          render: (ua: string) => (
                            <Tooltip title={ua || '未知'}>
                              <span style={{ fontSize: 12 }}>{ua || '—'}</span>
                            </Tooltip>
                          ),
                        },
                        {
                          title: '2FA 认证',
                          dataIndex: 'mfa_verified',
                          width: 100,
                          render: (ok: boolean) => <StatusPill tone={ok ? 'ok' : 'neutral'} dot={false} label={ok ? '已核验' : '未核验'} />,
                        },
                        {
                          title: '最近活跃',
                          dataIndex: 'last_active_at',
                          width: 155,
                          render: (ts: number) => (
                            <span className="oh-mono oh-tabular">{ts ? dayjs.unix(ts).format('MM-DD HH:mm:ss') : '—'}</span>
                          ),
                        },
                        {
                          title: '过期时间',
                          dataIndex: 'expires_at',
                          width: 155,
                          render: (ts: number) => (
                            <span className="oh-mono oh-tabular">{ts ? dayjs.unix(ts).format('MM-DD HH:mm') : '—'}</span>
                          ),
                        },
                        {
                          title: '操作',
                          key: 'act',
                          width: 105,
                          render: (_, s) => (
                            <Popconfirm
                              title="强制下线该会话？对方需要重新登录。"
                              disabled={s.is_current}
                              onConfirm={() => void revokeSession(s.id)}
                            >
                              <Button size="small" type="link" danger icon={<LogoutOutlined />} disabled={s.is_current}>
                                强制下线
                              </Button>
                            </Popconfirm>
                          ),
                        },
                      ]}
                    />
                  </Card>
                </Flex>
              ),
            },
            {
              key: 'license',
              label: (
                <Flex align="center" gap={6}>
                  <span>版本、更新与授权</span>
                  <StatusPill tone={badge.tone} dot={false} label={badge.label} />
                </Flex>
              ),
              children: (
                <Flex vertical gap={16}>
                  <Row gutter={[16, 16]}>
                    <Col xs={24} lg={12}>
                      <Card
                        size="small"
                        title="当前版本与配额用量"
                        extra={
                          <StatusPill
                            tone={capabilities.license.status === 'active' ? 'ee' : capabilities.license.status === 'community' ? 'ok' : 'warn'}
                            label={licenseStatusLabel[capabilities.license.status]}
                          />
                        }
                      >
                        <Flex vertical gap={14}>
                          <div>
                            <Flex justify="space-between" style={{ marginBottom: 5, fontSize: 12.5 }}>
                              <span>纳管主机配额</span>
                              <strong className="oh-tabular">
                                {hosts.used} / {formatQuotaLimit(hosts.limit)}{hostsUnlimited ? '' : ' 台'}
                              </strong>
                            </Flex>
                            <div style={{ height: 7, borderRadius: 999, background: 'var(--oh-bg-elevated)', overflow: 'hidden' }}>
                              <div
                                style={{
                                  width: `${hostPct}%`,
                                  height: '100%',
                                  borderRadius: 999,
                                  background: isEE ? 'var(--oh-ee)' : !hosts.can_add ? 'var(--oh-warn)' : 'var(--oh-brand)',
                                }}
                              />
                            </div>
                          </div>

                          <div>
                            <Flex justify="space-between" style={{ marginBottom: 5, fontSize: 12.5 }}>
                              <span>管理员席位配额</span>
                              <strong className="oh-tabular">
                                {seats.used} / {formatQuotaLimit(seats.limit)}{seatsUnlimited ? '' : ' 席'}
                              </strong>
                            </Flex>
                            <div style={{ height: 7, borderRadius: 999, background: 'var(--oh-bg-elevated)', overflow: 'hidden' }}>
                              <div
                                style={{
                                  width: `${seatPct}%`,
                                  height: '100%',
                                  borderRadius: 999,
                                  background: isEE ? 'var(--oh-ee)' : !seats.can_add ? 'var(--oh-warn)' : 'var(--oh-ok)',
                                }}
                              />
                            </div>
                          </div>

                          {capabilities.license.licensed_to && (
                            <div style={{ fontSize: 12, color: 'var(--oh-text-secondary)' }}>
                              授权主体：<strong>{capabilities.license.licensed_to}</strong>
                              {capabilities.license.expires_at ? ` · 到期：${capabilities.license.expires_at}` : ''}
                              {capabilities.license.days_remaining !== null ? `（剩余 ${capabilities.license.days_remaining} 天）` : ''}
                              {capabilities.license.max_orgs !== undefined && capabilities.license.max_orgs !== null
                                ? ` · 组织上限：${formatQuotaLimit(capabilities.license.max_orgs)}`
                                : ''}
                              {capabilities.license.cluster_nodes !== undefined && capabilities.license.cluster_nodes !== null
                                ? ` · HA 节点上限：${formatQuotaLimit(capabilities.license.cluster_nodes)}`
                                : ''}
                            </div>
                          )}

                          <Flex justify="space-between" align="center" wrap="wrap" gap={8}>
                            <FieldHint>
                              版本 {formatVersion(capabilities.version)} · 角色 {capabilities.actor.role} · 达到或超出软上限绝不锁死存量主机运维与备份导出。
                            </FieldHint>
                            {capabilities.license.status !== 'community' && (
                              <Button
                                size="small"
                                danger
                                icon={<DeleteOutlined />}
                                onClick={() => setDeleteLicenseOpen(true)}
                              >
                                移除当前 License
                              </Button>
                            )}
                          </Flex>
                        </Flex>
                      </Card>
                    </Col>

                    <Col xs={24} lg={12}>
                      <Card size="small" title="导入离线 EE License（Ed25519 验签）">
                        <Flex vertical gap={10}>
                          <Input.TextArea
                            rows={4}
                            className="oh-mono"
                            value={licenseText}
                            onChange={(e) => setLicenseText(e.target.value)}
                            placeholder="粘贴 OpsHub EE 离线 License 证书内容（-----BEGIN OPSHUB LICENSE-----）…"
                          />
                          <Flex justify="space-between" align="center" wrap="wrap" gap={8}>
                            <FieldHint>离线验签，无需外网连线，导入后即时刷新能力配置。</FieldHint>
                            <Button
                              type="primary"
                              className="oh-btn-ee"
                              icon={<CrownOutlined />}
                              loading={importing}
                              onClick={() => void handleImportLicense()}
                            >
                              校验并激活 License
                            </Button>
                          </Flex>
                        </Flex>
                      </Card>
                    </Col>
                  </Row>

                  <SystemUpgradePanel
                    edition={capabilities.edition}
                    actorRole={capabilities.actor.role}
                    actorPermissions={capabilities.actor.permissions}
                    checkUpdatesEnabled={Boolean(systemSettings?.check_updates_enabled ?? true)}
                    savingCheckUpdates={generalSaving}
                    onToggleCheckUpdates={handleToggleCheckUpdates}
                  />

                  <Card size="small" title="CE 社区版与 EE 企业版能力对照">
                    <Table
                      rowKey="key"
                      size="small"
                      pagination={false}
                      dataSource={CE_EE_MATRIX}
                      columns={[
                        { title: '能力模块', dataIndex: 'item', render: (v: string) => <strong>{v}</strong> },
                        { title: '社区版 CE（永久免费）', dataIndex: 'ce' },
                        {
                          title: '企业版 EE',
                          dataIndex: 'ee',
                          render: (v: string) => (
                            <Typography.Text style={{ color: v.startsWith('✦') ? 'var(--oh-ee)' : undefined, fontWeight: v.startsWith('✦') ? 600 : 400 }}>
                              {v}
                            </Typography.Text>
                          ),
                        },
                      ]}
                    />
                    {!isEE && (
                      <div style={{ marginTop: 10 }}>
                        <FieldHint>
                          如需多组织与精细 RBAC、双人变更审批、终端录像审计或 PostgreSQL 16 HA，在上方导入离线 EE License 即可平滑解锁。
                        </FieldHint>
                      </div>
                    )}
                  </Card>
                </Flex>
              ),
            },
            {
              key: 'ha',
              label: (
                <Flex align="center" gap={6}>
                  <span>高可用集群 (HA)</span>
                  {!capabilities.features.ha_cluster && <StatusPill tone="ee" dot={false} label="EE" />}
                </Flex>
              ),
              children: (
                <EEFeaturePreview
                  title="控制面多副本高可用（HA）与外置 PostgreSQL 16"
                  subtitle="基于外置 PostgreSQL 16（ha_leases 租约选主 + ha_agent_routes 路由表 + LISTEN/NOTIFY）与 Peer 内部 mTLS 单跳转发（X-OpsHub-Hop: 1 防环），实现无状态水平扩展与 15 秒级故障切换。"
                  cards={[
                    { title: '纯 PostgreSQL 16 底座', description: '使用 ha_leases 分布式选主与 LISTEN/NOTIFY 轻事件广播，部署极简零外部队列运维负担。' },
                    { title: 'Peer 内部 mTLS 单跳转发', description: '内置 CA 签发 Peer 证书双向认证，携带 X-OpsHub-Hop: 1 单跳防环护栏透传 Agent 控制面。' },
                    { title: '无损切换与租约防脑裂', description: '单调递增 fencing_token 与数据库服务器端时钟校验，杜绝跨节点时钟偏移脑裂。' },
                  ]}
                />
              ),
            },
            {
              key: 'whitelabel',
              label: (
                <Flex align="center" gap={6}>
                  <span>品牌白标定制</span>
                  {!capabilities.features.white_label && <StatusPill tone="ee" dot={false} label="EE" />}
                </Flex>
              ),
              children: (
                <EEFeaturePreview
                  title="EE 品牌白标定制与 OEM 交付"
                  subtitle="自定义企业控制台名称、安全清洗后的 SVG Logo、Favicon、登录页标语、自定义主题 CSS，并支持一键隐藏社区/版本徽章。"
                  cards={[
                    { title: '全站品牌与 Logo 定制', description: '自动清洗恶意脚本的 SVG Logo 与自定义浏览器 Favicon 实时生效。' },
                    { title: '自定义 CSS 深度主题', description: '通过 CodeMirror 6 CSS 编辑器覆盖界面风格与企业色板。' },
                    { title: '一键 OEM 去徽章', description: '开启 hide_badge 隐藏侧栏与页头版权徽章，满足企业 OEM 交付。' },
                  ]}
                />
              ),
            },
          ]}
        />
      </Card>

      <ChangePasswordModal open={pwOpen} onClose={() => setPwOpen(false)} />

      {/* Create / Edit Member Modal */}
      <Modal
        open={userModalOpen}
        title={editingUser ? `编辑成员：${editingUser.username}` : '新增成员账号'}
        onCancel={() => setUserModalOpen(false)}
        onOk={() => void submitUser()}
        confirmLoading={userSaving}
        okText={editingUser ? '保存修改' : '创建成员'}
        destroyOnHidden
      >
        <Form form={userForm} layout="vertical">
          {!editingUser && (
            <Form.Item name="username" label="登录用户名" rules={[{ required: true, message: '请输入用户名' }]}>
              <Input className="oh-mono" placeholder="ops-alice" />
            </Form.Item>
          )}
          <Flex gap={12}>
            <Form.Item name="display_name" label="显示名称" style={{ flex: 1 }}>
              <Input placeholder="Alice" />
            </Form.Item>
            <Form.Item name="email" label="邮箱（可选）" style={{ flex: 1 }}>
              <Input placeholder="alice@example.com" />
            </Form.Item>
          </Flex>
          <Flex gap={12}>
            <Form.Item name="role" label="成员角色" rules={[{ required: true }]} style={{ flex: 1 }}>
              <Select
                options={[
                  { value: 'owner', label: ROLE_LABELS.owner },
                  { value: 'admin', label: ROLE_LABELS.admin },
                  { value: 'operator', label: ROLE_LABELS.operator },
                  { value: 'viewer', label: ROLE_LABELS.viewer },
                ]}
              />
            </Form.Item>
            <Form.Item name="status" label="账号状态" rules={[{ required: true }]} style={{ width: 150 }}>
              <Select
                options={[
                  { value: 'active', label: '正常' },
                  { value: 'disabled', label: '已禁用' },
                ]}
              />
            </Form.Item>
          </Flex>
          <Form.Item
            name="password"
            label={editingUser ? '重置密码（留空则不修改）' : '初始登录密码'}
            rules={editingUser ? [] : [{ required: true, min: 8, message: '密码至少 8 位' }]}
          >
            <Input.Password placeholder={editingUser ? '留空保持原密码' : '至少 8 位强密码'} />
          </Form.Item>
        </Form>
      </Modal>

      {/* TOTP MFA Setup Modal */}
      <Modal
        open={mfaSetupData !== null}
        title="开启 TOTP 双因素认证 (2FA)"
        onCancel={() => {
          setMfaSetupData(null)
          setRecoveryCodes(null)
          setMfaCode('')
        }}
        footer={
          recoveryCodes ? (
            <Button
              type="primary"
              onClick={() => {
                setMfaSetupData(null)
                setRecoveryCodes(null)
                setMfaCode('')
              }}
            >
              我已保存恢复码
            </Button>
          ) : (
            <Flex justify="end" gap={8}>
              <Button onClick={() => setMfaSetupData(null)}>取消</Button>
              <Button type="primary" loading={mfaSubmitting} onClick={() => void verifyMfaSetup()}>
                校验并开启 2FA
              </Button>
            </Flex>
          )
        }
        width={560}
        destroyOnHidden
      >
        {recoveryCodes ? (
          <Flex vertical gap={12}>
            <IncidentBanner
              severity="warning"
              dismissible={false}
              title="请立即保存以下一次性恢复码；关闭弹窗后将无法再次查看。"
            />
            <pre className="oh-code-surface" style={{ padding: 12, margin: 0 }}>
              {recoveryCodes.join('\n')}
            </pre>
            <Button icon={<CopyOutlined />} onClick={() => copyText(recoveryCodes.join('\n'), '恢复码')}>
              复制全部恢复码
            </Button>
          </Flex>
        ) : (
          mfaSetupData && (
            <Flex vertical gap={12}>
              <FieldHint>
                请在 Google Authenticator / 1Password / Bitwarden 中手动添加密钥或导入下方的 otpauth URI，然后输入 6 位动态验证码完成校验。
              </FieldHint>
              <div>
                <Typography.Text strong style={{ display: 'block', marginBottom: 4 }}>
                  TOTP 密钥（{mfaSetupData.issuer} / {mfaSetupData.account}）
                </Typography.Text>
                <Flex gap={8}>
                  <Input readOnly value={mfaSetupData.secret} className="oh-mono" />
                  <Button icon={<CopyOutlined />} onClick={() => copyText(mfaSetupData.secret, 'TOTP 密钥')}>
                    复制
                  </Button>
                </Flex>
              </div>
              <div>
                <Typography.Text strong style={{ display: 'block', marginBottom: 4 }}>
                  otpauth URI
                </Typography.Text>
                <Flex gap={8}>
                  <Input readOnly value={mfaSetupData.otpauth_uri} className="oh-mono" />
                  <Button icon={<CopyOutlined />} onClick={() => copyText(mfaSetupData.otpauth_uri, 'otpauth URI')}>
                    复制
                  </Button>
                </Flex>
              </div>
              <div>
                <Typography.Text strong style={{ display: 'block', marginBottom: 4 }}>
                  输入 6 位动态验证码
                </Typography.Text>
                <Input
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                  placeholder="123456"
                  maxLength={8}
                  className="oh-mono"
                  onPressEnter={() => void verifyMfaSetup()}
                />
              </div>
            </Flex>
          )
        )}
      </Modal>

      {/* Disable MFA Modal */}
      <Modal
        open={mfaDisableOpen}
        title="停用 TOTP 双因素认证"
        onCancel={() => {
          setMfaDisableOpen(false)
          mfaDisableForm.resetFields()
        }}
        onOk={() => void submitMfaDisable()}
        confirmLoading={mfaSubmitting}
        okText="确认停用"
        okButtonProps={{ danger: true }}
        destroyOnHidden
      >
        <Form form={mfaDisableForm} layout="vertical">
          <Form.Item name="password" label="当前登录密码" rules={[{ required: true, message: '请输入当前密码' }]}>
            <Input.Password />
          </Form.Item>
          <Form.Item name="code" label="当前 6 位 TOTP 验证码或恢复码" rules={[{ required: true, message: '请输入验证码' }]}>
            <Input className="oh-mono" placeholder="123456" />
          </Form.Item>
        </Form>
      </Modal>

      <DangerConfirmModal
        open={deletingUser !== null}
        title={deletingUser ? `删除成员账号 ${deletingUser.username}？` : '删除成员账号'}
        impact="删除后该账号的所有活跃会话将被立即吊销且无法登录，历史审计记录仍将完整保留。"
        confirmTarget={deletingUser?.username}
        okText="确认删除"
        onCancel={() => setDeletingUser(null)}
        onConfirm={confirmDeleteUser}
      />

      <DangerConfirmModal
        open={deleteLicenseOpen}
        title="移除当前离线 License？"
        impact="移除后控制台将切回 CE 社区版能力配额视图；所有存量主机、网站、数据库和备份数据完全不受影响。"
        confirmTarget="REMOVE-LICENSE"
        okText="确认移除"
        onCancel={() => setDeleteLicenseOpen(false)}
        onConfirm={handleDeleteLicense}
      />
    </Flex>
  )
}
