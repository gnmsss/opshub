import { effectiveServerId } from '../hostScope.mjs'
import { useRequestScope } from '../hooks/useRequestScope'
import { useCallback, useEffect, useLayoutEffect, useMemo, useState } from 'react'
import {
  App,
  Button,
  Card,
  Col,
  Drawer,
  Flex,
  Form,
  Input,
  InputNumber,
  Modal,
  Row,
  Segmented,
  Select,
  Space,
  Switch,
  Table,
  Tabs,
  Tag,
  Tooltip,
  Typography,
} from 'antd'
import {
  CloudDownloadOutlined,
  DeleteOutlined,
  EditOutlined,
  FileTextOutlined,
  PlayCircleOutlined,
  PlusOutlined,
  PoweroffOutlined,
  ReloadOutlined,
  SearchOutlined,
  SettingOutlined,
  SyncOutlined,
} from '@ant-design/icons'

import BrandIcon from '../components/common/BrandIcon'
import DangerConfirmModal from '../components/common/DangerConfirmModal'
import FieldHint from '../components/common/FieldHint'
import IncidentBanner from '../components/common/IncidentBanner'
import PageHeader from '../components/common/PageHeader'
import StatusPill from '../components/common/StatusPill'
import { useHostScope } from '../contexts/HostScopeContext'
import {
  wave2Api,
  type AppInstance,
  type PHPINIConfig,
  type RuntimeCatalogResponse,
  type RuntimeInstallation,
  type RuntimeLanguage,
  type RuntimeMode,
} from '../services/wave2Api'

const LANG_LABEL: Record<RuntimeLanguage, string> = {
  php: 'PHP',
  node: 'Node.js',
  python: 'Python',
  java: 'Java',
}

interface EnvEntry {
  key: string
  value: string
}

function defaultArgvFor(lang: RuntimeLanguage): string[] {
  if (lang === 'node') return ['node', 'server.js']
  if (lang === 'python') return ['gunicorn', '-w', '2', '-b', '127.0.0.1:8000', 'app:app']
  if (lang === 'java') return ['java', '-jar', 'app.jar']
  return ['php-fpm', '-F']
}

export default function RuntimesPage() {
  const { scopeServerId } = useHostScope()
  return <ScopedRuntimesPage key={scopeServerId} />
}

function ScopedRuntimesPage() {
  const { message } = App.useApp()
  const { servers, scopeServerId } = useHostScope()

  const onlineServers = useMemo(() => servers.filter((s) => s.online), [servers])
  const [localServerId, setSelectedServerId] = useState<string>('')
  const selectedServerId = effectiveServerId(scopeServerId, localServerId || onlineServers[0]?.id || servers[0]?.id) || ''
  const reads = useRequestScope(selectedServerId)
  const actions = useRequestScope(selectedServerId)
  const iniReads = useRequestScope(selectedServerId)
  const logReads = useRequestScope(selectedServerId)
  const [activeTab, setActiveTab] = useState<'runtimes' | 'instances'>('runtimes')
  const [langFilter, setLangFilter] = useState<'all' | RuntimeLanguage>('all')

  const [catalog, setCatalog] = useState<RuntimeCatalogResponse | null>(null)
  const [runtimes, setRuntimes] = useState<RuntimeInstallation[]>([])
  const [instances, setInstances] = useState<AppInstance[]>([])
  const [loading, setLoading] = useState(true)
  const [detecting, setDetecting] = useState(false)

  // Install Runtime Modal
  const [installOpen, setInstallOpen] = useState(false)
  const [installing, setInstalling] = useState(false)
  const [installForm] = Form.useForm<{ language: RuntimeLanguage; version: string; mode: RuntimeMode }>()
  const installLang = Form.useWatch('language', installForm) ?? 'php'

  // PHP-INI Modal
  const [phpIniTarget, setPhpIniTarget] = useState<RuntimeInstallation | null>(null)
  const [phpIniPath, setPhpIniPath] = useState('')
  const [phpIniLoading, setPhpIniLoading] = useState(false)
  const [phpIniSaving, setPhpIniSaving] = useState(false)
  const [phpIniForm] = Form.useForm<PHPINIConfig>()

  // Uninstall Runtime L2
  const [uninstallTarget, setUninstallTarget] = useState<RuntimeInstallation | null>(null)

  // App Instance Modal
  const [instanceModalOpen, setInstanceModalOpen] = useState(false)
  const [editingInstance, setEditingInstance] = useState<AppInstance | null>(null)
  const [instanceSaving, setInstanceSaving] = useState(false)
  const [instanceForm] = Form.useForm()
  const instanceLang: RuntimeLanguage = Form.useWatch('language', instanceForm) ?? 'node'

  // App Instance Logs Drawer
  const [logInstance, setLogInstance] = useState<AppInstance | null>(null)
  const [logLines, setLogLines] = useState(200)
  const [logText, setLogText] = useState('')
  const [logLoading, setLogLoading] = useState(false)

  // Delete Instance L2
  const [deleteInstanceTarget, setDeleteInstanceTarget] = useState<AppInstance | null>(null)
  const [busyInstanceId, setBusyInstanceId] = useState<string | null>(null)

  const serverMap = useMemo(() => new Map(servers.map((s) => [s.id, s])), [servers])

  useLayoutEffect(() => {
    setRuntimes([]); setInstances([]); setInstallOpen(false); setPhpIniTarget(null)
    setUninstallTarget(null); setInstanceModalOpen(false); setEditingInstance(null)
    setLogInstance(null); setLogText(''); setDeleteInstanceTarget(null)
    setDetecting(false); setInstalling(false); setPhpIniSaving(false); setInstanceSaving(false)
  }, [selectedServerId])

  const loadCatalog = useCallback(async () => {
    try {
      const cat = await wave2Api.runtimeCatalog()
      setCatalog(cat)
    } catch {
      // handled globally
    }
  }, [])

  const loadData = useCallback(async () => {
    const lease = reads.begin()
    if (!lease.current()) return
    setLoading(true)
    try {
      const [instList, rtList] = await Promise.all([
        wave2Api.listAppInstances(
          scopeServerId !== 'all' ? { server_id: scopeServerId } : undefined,
        ),
        selectedServerId ? wave2Api.listServerRuntimes(selectedServerId) : Promise.resolve([]),
      ])
      if (!lease.current()) return
      setInstances(Array.isArray(instList) ? instList : [])
      setRuntimes(Array.isArray(rtList) ? rtList : [])
    } catch {
      // handled globally
    } finally {
      if (lease.current()) setLoading(false)
    }
  }, [scopeServerId, selectedServerId, reads])

  useEffect(() => {
    void loadCatalog()
  }, [loadCatalog])

  useEffect(() => {
    void loadData()
  }, [loadData])

  const handleDetect = async () => {
    if (!selectedServerId) return
    const lease = reads.begin()
    if (!lease.current()) return
    setDetecting(true)
    try {
      const list = await wave2Api.detectServerRuntimes(selectedServerId)
      if (!lease.current()) return
      setRuntimes(Array.isArray(list) ? list : [])
      message.success(`探测完成，发现 ${Array.isArray(list) ? list.length : 0} 个运行环境`)
    } catch {
      // handled globally
    } finally {
      if (lease.current()) setDetecting(false)
    }
  }

  const openInstallModal = (presetLang?: RuntimeLanguage) => {
    const lang = presetLang ?? 'php'
    const spec = catalog?.languages.find((l) => l.language === lang)
    const defaultVer = spec?.versions.find((v) => v.lts)?.version ?? spec?.versions[0]?.version ?? ''
    const defaultMode: RuntimeMode = spec?.modes[0] ?? 'docker'
    installForm.setFieldsValue({ language: lang, version: defaultVer, mode: defaultMode })
    setInstallOpen(true)
  }

  const handleInstallSubmit = async () => {
    if (!selectedServerId) return
    const lease = actions.begin()
    const v = await installForm.validateFields()
    if (!lease.current()) return
    setInstalling(true)
    try {
      await wave2Api.installServerRuntime(selectedServerId, v)
      if (!lease.current()) return
      message.success(`已安装 ${LANG_LABEL[v.language]} ${v.version} (${v.mode === 'docker' ? '容器' : '本机'})`)
      setInstallOpen(false)
      await loadData()
    } catch {
      // handled globally
    } finally {
      if (lease.current()) setInstalling(false)
    }
  }

  const openPHPINI = async (rt: RuntimeInstallation) => {
    const lease = iniReads.begin()
    if (!lease.current()) return
    setPhpIniTarget(rt)
    setPhpIniLoading(true)
    setPhpIniPath('')
    try {
      const res = await wave2Api.getPHPINI(rt.server_id, rt.id)
      if (!lease.current()) return
      setPhpIniPath(res.path || '')
      phpIniForm.setFieldsValue(res.config)
    } catch {
      if (lease.current()) setPhpIniTarget(null)
    } finally {
      if (lease.current()) setPhpIniLoading(false)
    }
  }

  const savePHPINI = async () => {
    if (!phpIniTarget) return
    const lease = actions.begin()
    const v = await phpIniForm.validateFields()
    if (!lease.current()) return
    setPhpIniSaving(true)
    try {
      await wave2Api.updatePHPINI(phpIniTarget.server_id, phpIniTarget.id, v)
      if (!lease.current()) return
      message.success('php.ini 参数已更新并生效')
      setPhpIniTarget(null)
      await loadData()
    } catch {
      // handled globally
    } finally {
      if (lease.current()) setPhpIniSaving(false)
    }
  }

  const openCreateInstance = () => {
    setEditingInstance(null)
    instanceForm.resetFields()
    const defaultServer = scopeServerId !== 'all' ? scopeServerId : selectedServerId || onlineServers[0]?.id
    const lang: RuntimeLanguage = 'node'
    const spec = catalog?.languages.find((l) => l.language === lang)
    instanceForm.setFieldsValue({
      server_id: defaultServer,
      language: lang,
      runtime_version: spec?.versions.find((v) => v.lts)?.version ?? spec?.versions[0]?.version ?? '20',
      mode: 'docker',
      root_dir: '/var/www/my-app',
      start_argv_lines: defaultArgvFor(lang).join('\n'),
      port: 3000,
      run_as_user: 'www-data',
      auto_restart: true,
      env_entries: [] as EnvEntry[],
      clear_env: false,
    })
    setInstanceModalOpen(true)
  }

  const openEditInstance = (inst: AppInstance) => {
    setEditingInstance(inst)
    instanceForm.resetFields()
    instanceForm.setFieldsValue({
      server_id: inst.server_id,
      name: inst.name,
      language: inst.language,
      runtime_version: inst.runtime_version,
      mode: inst.mode,
      root_dir: inst.root_dir,
      start_argv_lines: (inst.start_argv ?? []).join('\n'),
      port: inst.port,
      run_as_user: inst.run_as_user || 'www-data',
      auto_restart: inst.auto_restart,
      env_entries: [] as EnvEntry[],
      clear_env: false,
    })
    setInstanceModalOpen(true)
  }

  const submitInstance = async () => {
    const lease = actions.begin()
    const v = await instanceForm.validateFields()
    if (!lease.current() || (scopeServerId !== 'all' && (editingInstance?.server_id || v.server_id) !== scopeServerId)) return
    const argv = String(v.start_argv_lines ?? '')
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean)
    if (argv.length === 0) {
      message.warning('请至少填写一行启动参数 (start_argv)')
      return
    }
    const envPairs = ((v.env_entries ?? []) as EnvEntry[]).filter((e) => e && e.key?.trim())
    const envMap: Record<string, string> | undefined =
      envPairs.length > 0
        ? Object.fromEntries(envPairs.map((e) => [e.key.trim(), String(e.value ?? '')]))
        : undefined

    setInstanceSaving(true)
    try {
      if (editingInstance) {
        await wave2Api.updateAppInstance(editingInstance.id, {
          name: String(v.name).trim(),
          runtime_version: String(v.runtime_version).trim(),
          mode: v.mode,
          root_dir: String(v.root_dir).trim(),
          start_argv: argv,
          port: Number(v.port),
          run_as_user: String(v.run_as_user ?? '').trim() || undefined,
          auto_restart: Boolean(v.auto_restart),
          ...(v.clear_env ? { clear_env: true } : envMap ? { env: envMap } : {}),
        })
        if (!lease.current()) return
        message.success(`托管应用 ${v.name} 已更新`)
      } else {
        await wave2Api.createAppInstance({
          server_id: v.server_id,
          name: String(v.name).trim(),
          language: v.language,
          runtime_version: String(v.runtime_version).trim(),
          mode: v.mode,
          root_dir: String(v.root_dir).trim(),
          start_argv: argv,
          port: Number(v.port),
          run_as_user: String(v.run_as_user ?? '').trim() || undefined,
          auto_restart: Boolean(v.auto_restart),
          ...(envMap ? { env: envMap } : {}),
        })
        if (!lease.current()) return
        message.success(`托管应用 ${v.name} 已创建`)
      }
      setInstanceModalOpen(false)
      await loadData()
    } catch {
      // handled globally
    } finally {
      if (lease.current()) setInstanceSaving(false)
    }
  }

  const handleControlInstance = async (inst: AppInstance, action: 'start' | 'stop' | 'restart') => {
    const lease = actions.begin()
    if (!lease.current()) return
    setBusyInstanceId(inst.id)
    try {
      await wave2Api.controlAppInstance(inst.id, action)
      if (!lease.current()) return
      const label = action === 'start' ? '启动' : action === 'stop' ? '停止' : '重启'
      message.success(`已执行 ${label}：${inst.name}`)
      await loadData()
    } catch {
      // handled globally
    } finally {
      if (lease.current()) setBusyInstanceId(null)
    }
  }

  const loadInstanceLogs = useCallback(async (inst: AppInstance, lines: number) => {
    const lease = logReads.begin()
    if (!lease.current()) return
    setLogLoading(true)
    try {
      const res = await wave2Api.appInstanceLogs(inst.id, lines)
      if (!lease.current()) return
      setLogText(res.log || '')
    } catch (e) {
      if (lease.current()) setLogText(`读取日志失败：${(e as Error).message}`)
    } finally {
      if (lease.current()) setLogLoading(false)
    }
  }, [logReads])

  const openLogs = (inst: AppInstance) => {
    setLogInstance(inst)
    setLogLines(200)
    void loadInstanceLogs(inst, 200)
  }

  const filteredRuntimes = useMemo(
    () => (langFilter === 'all' ? runtimes : runtimes.filter((r) => r.language === langFilter)),
    [runtimes, langFilter],
  )

  const filteredInstances = useMemo(
    () => (langFilter === 'all' ? instances : instances.filter((i) => i.language === langFilter)),
    [instances, langFilter],
  )

  const selectedInstallSpec = catalog?.languages.find((l) => l.language === installLang)
  const selectedInstanceSpec = catalog?.languages.find((l) => l.language === instanceLang)

  return (
    <Flex vertical gap={14}>
      <PageHeader
        title="多语言运行环境"
        badge={
          <StatusPill
            tone="ok"
            label={`免源码编译 · ${catalog?.languages.length ?? 4} 大运行时`}
            tooltip="支持 Docker 容器化（默认）与本机受管包，可直接对接网站管理反代与 PHP-FPM"
          />
        }
        subtitle="PHP-FPM / Node.js / Python / Java 多版本管理、一键探测、PHP-INI 调优与结构化进程托管"
        extra={
          <Space wrap>
            <Button icon={<ReloadOutlined />} loading={loading} onClick={() => void loadData()} />
            <Button
              icon={<CloudDownloadOutlined />}
              disabled={!selectedServerId}
              onClick={() => openInstallModal()}
            >
              安装运行环境
            </Button>
            <Button
              type="primary"
              icon={<PlusOutlined />}
              disabled={servers.length === 0}
              onClick={openCreateInstance}
            >
              新建托管应用
            </Button>
          </Space>
        }
      />

      {catalog && (
        <Row gutter={[12, 12]}>
          {catalog.languages.map((spec) => {
            const installedCount = runtimes.filter(
              (r) => r.language === spec.language && r.status === 'installed',
            ).length
            const runningApps = instances.filter(
              (i) => i.language === spec.language && i.status === 'running',
            ).length
            return (
              <Col key={spec.language} xs={24} sm={12} xl={6}>
                <Card size="small" hoverable onClick={() => setLangFilter(spec.language)}>
                  <Flex vertical gap={8}>
                    <Flex justify="space-between" align="center">
                      <Flex align="center" gap={8}>
                        <BrandIcon name={spec.language} size={24} />
                        <strong>{spec.display_name}</strong>
                      </Flex>
                      <StatusPill
                        tone={installedCount > 0 ? 'ok' : 'neutral'}
                        dot={installedCount > 0}
                        label={installedCount > 0 ? `${installedCount} 已装` : '可安装'}
                      />
                    </Flex>
                    <Flex gap={4} wrap="wrap">
                      {spec.versions.map((v) => (
                        <Tag key={v.version} style={{ marginInlineEnd: 0 }}>
                          <span className="oh-mono oh-tabular">{v.version}</span>
                          {v.lts ? ' LTS' : ''}
                        </Tag>
                      ))}
                    </Flex>
                    <Flex justify="space-between" align="center">
                      <span style={{ fontSize: 11.5, color: 'var(--oh-text-muted)' }}>
                        运行中应用：<strong className="oh-tabular">{runningApps}</strong>
                      </span>
                      <Button
                        size="small"
                        type="link"
                        disabled={!selectedServerId}
                        onClick={(e) => {
                          e.stopPropagation()
                          openInstallModal(spec.language)
                        }}
                      >
                        安装版本
                      </Button>
                    </Flex>
                  </Flex>
                </Card>
              </Col>
            )
          })}
        </Row>
      )}

      <Card size="small" styles={{ body: { paddingTop: 4 } }}>
        <Flex justify="space-between" align="center" wrap="wrap" gap={10} style={{ marginBottom: 8 }}>
          <Segmented
            size="small"
            value={langFilter}
            onChange={(v) => setLangFilter(v as typeof langFilter)}
            options={[
              { value: 'all', label: '全部语言' },
              { value: 'php', label: 'PHP' },
              { value: 'node', label: 'Node.js' },
              { value: 'python', label: 'Python' },
              { value: 'java', label: 'Java' },
            ]}
          />
          <Flex align="center" gap={8} wrap="wrap">
            {scopeServerId === 'all' && (
              <Select
                size="small"
                style={{ width: 200 }}
                placeholder="选择查看的主机"
                value={selectedServerId || undefined}
                onChange={setSelectedServerId}
                disabled={scopeServerId !== 'all'}
                options={servers.map((s) => ({
                  value: s.id,
                  label: `${s.name}${s.online ? '' : ' (离线)'}`,
                }))}
              />
            )}
            <Button
              size="small"
              icon={<SearchOutlined />}
              loading={detecting}
              disabled={!selectedServerId}
              onClick={() => void handleDetect()}
            >
              自动探测本机环境
            </Button>
          </Flex>
        </Flex>

        <Tabs
          activeKey={activeTab}
          onChange={(k) => setActiveTab(k as typeof activeTab)}
          items={[
            {
              key: 'runtimes',
              label: `已安装运行环境 (${filteredRuntimes.length})`,
              children: (
                <Table<RuntimeInstallation>
                  rowKey="id"
                  size="small"
                  loading={loading}
                  pagination={false}
                  scroll={{ x: 'max-content' }}
                  dataSource={filteredRuntimes}
                  locale={{ emptyText: '该主机尚未登记运行环境，可点击「自动探测本机环境」或「安装运行环境」' }}
                  columns={[
                    {
                      title: '语言与版本',
                      key: 'lang',
                      render: (_, r) => (
                        <Flex align="center" gap={8}>
                          <strong>{LANG_LABEL[r.language]}</strong>
                          <span className="oh-mono oh-tabular">{r.version}</span>
                        </Flex>
                      ),
                    },
                    {
                      title: '运行模式',
                      dataIndex: 'mode',
                      width: 110,
                      render: (m: RuntimeMode) => (
                        <StatusPill tone={m === 'docker' ? 'brand' : 'neutral'} dot={false} label={m === 'docker' ? 'Docker 容器' : '本机受管'} />
                      ),
                    },
                    {
                      title: '路径 / 镜像 / 端口',
                      key: 'detail',
                      render: (_, r) => (
                        <Flex vertical gap={2}>
                          <span className="oh-mono" style={{ fontSize: 12 }}>
                            {r.meta?.docker_image || r.install_path || '—'}
                          </span>
                          <Flex gap={6} wrap="wrap" style={{ fontSize: 11.5, color: 'var(--oh-text-muted)' }}>
                            {r.meta?.fpm_port ? <span className="oh-mono oh-tabular">FPM :{r.meta.fpm_port}</span> : null}
                            {r.meta?.detected_from ? <span>来源: {r.meta.detected_from}</span> : null}
                            {r.meta?.extensions?.length ? (
                              <span>扩展: {r.meta.extensions.slice(0, 6).join(', ')}{r.meta.extensions.length > 6 ? '…' : ''}</span>
                            ) : null}
                          </Flex>
                        </Flex>
                      ),
                    },
                    {
                      title: '状态',
                      dataIndex: 'status',
                      width: 110,
                      render: (st: RuntimeInstallation['status'], r) => (
                        <StatusPill
                          tone={st === 'installed' ? 'ok' : st === 'failed' ? 'err' : 'warn'}
                          label={st === 'installed' ? '已就绪' : st === 'installing' ? '安装中' : st === 'removing' ? '卸载中' : '失败'}
                          tooltip={r.meta?.error_message}
                        />
                      ),
                    },
                    {
                      title: '操作',
                      key: 'act',
                      width: 170,
                      render: (_, r) => (
                        <Space size={4}>
                          {r.language === 'php' && (
                            <Button
                              size="small"
                              type="link"
                              icon={<SettingOutlined />}
                              onClick={() => void openPHPINI(r)}
                            >
                              php.ini
                            </Button>
                          )}
                          <Button
                            size="small"
                            type="link"
                            danger
                            icon={<DeleteOutlined />}
                            onClick={() => setUninstallTarget(r)}
                          >
                            卸载
                          </Button>
                        </Space>
                      ),
                    },
                  ]}
                />
              ),
            },
            {
              key: 'instances',
              label: `托管应用实例 (${filteredInstances.length})`,
              children: (
                <Table<AppInstance>
                  rowKey="id"
                  size="small"
                  loading={loading}
                  pagination={{ pageSize: 20, hideOnSinglePage: true }}
                  scroll={{ x: 'max-content' }}
                  dataSource={filteredInstances}
                  locale={{ emptyText: '暂无托管应用实例，点击右上角「新建托管应用」即可部署 Node / Python / Java / PHP 应用' }}
                  columns={[
                    {
                      title: '应用名称',
                      key: 'name',
                      render: (_, r) => (
                        <Flex vertical gap={2}>
                          <strong>{r.name}</strong>
                          <span style={{ fontSize: 11.5, color: 'var(--oh-text-muted)' }}>
                            {serverMap.get(r.server_id)?.name ?? r.server_id} · {r.run_as_user || 'root'}
                            {r.auto_restart ? ' · 自动拉起' : ''}
                          </span>
                        </Flex>
                      ),
                    },
                    {
                      title: '运行时',
                      key: 'rt',
                      width: 155,
                      render: (_, r) => (
                        <Flex align="center" gap={6}>
                          <StatusPill tone="brand" dot={false} label={`${LANG_LABEL[r.language]} ${r.runtime_version}`} mono />
                          <Tag style={{ marginInlineEnd: 0 }}>{r.mode === 'docker' ? '容器' : '本机'}</Tag>
                        </Flex>
                      ),
                    },
                    {
                      title: '监听端口 / Upstream',
                      key: 'port',
                      width: 185,
                      render: (_, r) => (
                        <Flex vertical gap={2}>
                          <span className="oh-mono oh-tabular">:{r.port}</span>
                          {r.upstream_target && (
                            <span className="oh-mono" style={{ fontSize: 11, color: 'var(--oh-text-muted)' }}>
                              {r.upstream_target}
                            </span>
                          )}
                        </Flex>
                      ),
                    },
                    {
                      title: '目录与启动参数 (start_argv)',
                      key: 'cmd',
                      render: (_, r) => (
                        <Flex vertical gap={2}>
                          <span className="oh-mono" style={{ fontSize: 11.5 }}>{r.root_dir}</span>
                          <span className="oh-mono" style={{ fontSize: 11, color: 'var(--oh-text-muted)' }}>
                            {(r.start_argv ?? []).join(' ')}
                          </span>
                          {r.env_keys && r.env_keys.length > 0 && (
                            <span style={{ fontSize: 11, color: 'var(--oh-text-muted)' }}>
                              环境变量键：{r.env_keys.join(', ')}（密文不回显）
                            </span>
                          )}
                        </Flex>
                      ),
                    },
                    {
                      title: '状态',
                      dataIndex: 'status',
                      width: 100,
                      render: (st: AppInstance['status']) => (
                        <StatusPill
                          tone={st === 'running' ? 'ok' : st === 'error' ? 'err' : st === 'starting' ? 'warn' : 'neutral'}
                          label={st === 'running' ? '运行中' : st === 'error' ? '异常' : st === 'starting' ? '启动中' : '已停止'}
                        />
                      ),
                    },
                    {
                      title: '操作',
                      key: 'act',
                      width: 220,
                      render: (_, r) => (
                        <Space size={2}>
                          {r.status === 'running' ? (
                            <Tooltip title="停止">
                              <Button
                                size="small"
                                type="text"
                                icon={<PoweroffOutlined />}
                                loading={busyInstanceId === r.id}
                                onClick={() => void handleControlInstance(r, 'stop')}
                              />
                            </Tooltip>
                          ) : (
                            <Tooltip title="启动">
                              <Button
                                size="small"
                                type="text"
                                icon={<PlayCircleOutlined />}
                                loading={busyInstanceId === r.id}
                                onClick={() => void handleControlInstance(r, 'start')}
                              />
                            </Tooltip>
                          )}
                          <Tooltip title="重启">
                            <Button
                              size="small"
                              type="text"
                              icon={<SyncOutlined />}
                              loading={busyInstanceId === r.id}
                              onClick={() => void handleControlInstance(r, 'restart')}
                            />
                          </Tooltip>
                          <Tooltip title="实时日志">
                            <Button size="small" type="text" icon={<FileTextOutlined />} onClick={() => openLogs(r)} />
                          </Tooltip>
                          <Tooltip title="编辑">
                            <Button size="small" type="text" icon={<EditOutlined />} onClick={() => openEditInstance(r)} />
                          </Tooltip>
                          <Tooltip title="删除">
                            <Button
                              size="small"
                              type="text"
                              danger
                              icon={<DeleteOutlined />}
                              onClick={() => setDeleteInstanceTarget(r)}
                            />
                          </Tooltip>
                        </Space>
                      ),
                    },
                  ]}
                />
              ),
            },
          ]}
        />
      </Card>

      {/* Install Runtime Modal */}
      <Modal
        open={installOpen}
        title={`安装运行环境 · ${serverMap.get(selectedServerId)?.name ?? selectedServerId}`}
        onCancel={() => setInstallOpen(false)}
        onOk={() => void handleInstallSubmit()}
        confirmLoading={installing}
        okText="开始安装"
        destroyOnHidden
      >
        <Form form={installForm} layout="vertical">
          <Form.Item name="language" label="语言" rules={[{ required: true }]}>
            <Select
              options={(catalog?.languages ?? []).map((l) => ({ value: l.language, label: l.display_name }))}
              onChange={(lang: RuntimeLanguage) => {
                const spec = catalog?.languages.find((l) => l.language === lang)
                installForm.setFieldsValue({
                  version: spec?.versions.find((v) => v.lts)?.version ?? spec?.versions[0]?.version,
                  mode: spec?.modes[0] ?? 'docker',
                })
              }}
            />
          </Form.Item>
          <Form.Item name="version" label="版本" rules={[{ required: true, message: '请选择版本' }]}>
            <Select
              options={(selectedInstallSpec?.versions ?? []).map((v) => ({
                value: v.version,
                label: `${v.version}${v.lts ? ' (LTS)' : ''} — ${v.docker_image}`,
              }))}
            />
          </Form.Item>
          <Form.Item name="mode" label="安装模式" rules={[{ required: true }]}>
            <Segmented
              options={[
                { value: 'docker', label: 'Docker 容器化（推荐，免编译）' },
                { value: 'native', label: '本机受管包' },
              ]}
            />
          </Form.Item>
          {selectedInstallSpec?.supports_php_ini && (
            <FieldHint>
              安装 PHP 时将内置常用扩展（{(catalog?.default_php_extensions ?? []).slice(0, 8).join(', ')} 等），安装后可直接在线调节 php.ini。
            </FieldHint>
          )}
        </Form>
      </Modal>

      {/* PHP-INI Modal */}
      <Modal
        open={phpIniTarget !== null}
        title={`php.ini 核心参数 · PHP ${phpIniTarget?.version ?? ''}`}
        onCancel={() => setPhpIniTarget(null)}
        onOk={() => void savePHPINI()}
        confirmLoading={phpIniSaving}
        okText="保存并重载"
        destroyOnHidden
      >
        {phpIniPath && (
          <div style={{ marginBottom: 12 }}>
            <StatusPill tone="brand" dot={false} label={phpIniPath} mono />
          </div>
        )}
        <Form form={phpIniForm} layout="vertical" disabled={phpIniLoading}>
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="memory_limit" label="memory_limit" rules={[{ required: true }]}>
                <Input className="oh-mono" placeholder="256M" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="max_execution_time" label="max_execution_time (秒)" rules={[{ required: true }]}>
                <InputNumber min={5} max={3600} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="upload_max_filesize" label="upload_max_filesize" rules={[{ required: true }]}>
                <Input className="oh-mono" placeholder="64M" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="post_max_size" label="post_max_size" rules={[{ required: true }]}>
                <Input className="oh-mono" placeholder="64M" />
              </Form.Item>
            </Col>
          </Row>
        </Form>
      </Modal>

      {/* Create / Edit App Instance Modal */}
      <Modal
        open={instanceModalOpen}
        title={editingInstance ? `编辑托管应用 · ${editingInstance.name}` : '新建托管应用实例'}
        onCancel={() => setInstanceModalOpen(false)}
        onOk={() => void submitInstance()}
        confirmLoading={instanceSaving}
        okText={editingInstance ? '保存变更' : '创建实例'}
        width={640}
        destroyOnHidden
      >
        <Form form={instanceForm} layout="vertical">
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="name" label="应用名称" rules={[{ required: true, message: '请输入应用名称' }]}>
                <Input placeholder="my-api-service" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="server_id" label="部署主机" rules={[{ required: true, message: '请选择主机' }]}>
                <Select
                  disabled={Boolean(editingInstance) || scopeServerId !== 'all'}
                  options={servers.filter(s => scopeServerId === 'all' || s.id === scopeServerId).map((s) => ({
                    value: s.id,
                    label: `${s.name}${s.online ? '' : ' (离线)'}`,
                  }))}
                />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="language" label="语言" rules={[{ required: true }]}>
                <Select
                  disabled={Boolean(editingInstance)}
                  options={(catalog?.languages ?? []).map((l) => ({ value: l.language, label: l.display_name }))}
                  onChange={(lang: RuntimeLanguage) => {
                    const spec = catalog?.languages.find((l) => l.language === lang)
                    instanceForm.setFieldsValue({
                      runtime_version: spec?.versions.find((v) => v.lts)?.version ?? spec?.versions[0]?.version,
                      port: spec?.versions[0]?.default_port ?? 3000,
                      start_argv_lines: defaultArgvFor(lang).join('\n'),
                    })
                  }}
                />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="runtime_version" label="运行时版本" rules={[{ required: true }]}>
                <Select
                  options={(selectedInstanceSpec?.versions ?? []).map((v) => ({
                    value: v.version,
                    label: `${v.version}${v.lts ? ' (LTS)' : ''}`,
                  }))}
                />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="mode" label="隔离模式" rules={[{ required: true }]}>
                <Select
                  options={[
                    { value: 'docker', label: 'Docker 容器' },
                    { value: 'native', label: '本机 systemd' },
                  ]}
                />
              </Form.Item>
            </Col>
          </Row>

          <Row gutter={12}>
            <Col span={14}>
              <Form.Item name="root_dir" label="项目根目录" rules={[{ required: true, message: '请输入绝对路径' }]}>
                <Input className="oh-mono" placeholder="/var/www/my-app" />
              </Form.Item>
            </Col>
            <Col span={5}>
              <Form.Item name="port" label="监听端口" rules={[{ required: true }]}>
                <InputNumber min={1} max={65535} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={5}>
              <Form.Item name="run_as_user" label="运行用户">
                <Input className="oh-mono" placeholder="www-data" />
              </Form.Item>
            </Col>
          </Row>

          <Form.Item
            name="start_argv_lines"
            label="启动命令参数（每行一个参数，安全 argv 数组，禁止 shell 拼接）"
            rules={[{ required: true, message: '请输入启动参数' }]}
          >
            <Input.TextArea
              rows={3}
              className="oh-mono"
              placeholder={'node\ndist/server.js\n--port\n3000'}
            />
          </Form.Item>

          <Form.Item name="auto_restart" label="异常退出自动拉起" valuePropName="checked">
            <Switch />
          </Form.Item>

          {editingInstance && (editingInstance.env_keys?.length ?? 0) > 0 && (
            <div style={{ marginBottom: 10 }}>
              <IncidentBanner
                severity="info"
                dismissible={false}
                title={`当前已加密保存 ${editingInstance.env_keys?.length ?? 0} 个环境变量键（${editingInstance.env_keys?.join(', ')}）`}
                description="留空下方列表则保持原加密变量不变；填写新键值对将整体替换环境变量。"
              />
            </div>
          )}

          <Form.List name="env_entries">
            {(fields, { add, remove }) => (
              <Flex vertical gap={8} style={{ marginBottom: 8 }}>
                <Flex justify="space-between" align="center">
                  <Typography.Text strong style={{ fontSize: 12.5 }}>
                    环境变量（静态加密存储）
                  </Typography.Text>
                  <Button size="small" icon={<PlusOutlined />} onClick={() => add({ key: '', value: '' })}>
                    添加变量
                  </Button>
                </Flex>
                {fields.map(({ key, name, ...restField }) => (
                  <Flex key={key} gap={8} align="baseline">
                    <Form.Item {...restField} name={[name, 'key']} style={{ flex: 1, marginBottom: 0 }}>
                      <Input className="oh-mono" placeholder="NODE_ENV" />
                    </Form.Item>
                    <Form.Item {...restField} name={[name, 'value']} style={{ flex: 2, marginBottom: 0 }}>
                      <Input.Password className="oh-mono" placeholder="变量值（保存后不回显）" />
                    </Form.Item>
                    <Button type="text" danger icon={<DeleteOutlined />} onClick={() => remove(name)} />
                  </Flex>
                ))}
              </Flex>
            )}
          </Form.List>

          {editingInstance && (
            <Form.Item name="clear_env" label="清空所有已存环境变量" valuePropName="checked">
              <Switch />
            </Form.Item>
          )}
        </Form>
      </Modal>

      {/* App Instance Logs Drawer */}
      <Drawer
        open={logInstance !== null}
        title={`应用日志 · ${logInstance?.name ?? ''}`}
        width={760}
        styles={{
          wrapper: { maxWidth: '100vw' },
          body: { display: 'flex', flexDirection: 'column', overflow: 'hidden' },
        }}
        onClose={() => setLogInstance(null)}
        extra={
          <Space>
            <Select
              size="small"
              value={logLines}
              style={{ width: 100 }}
              onChange={(n) => {
                setLogLines(n)
                if (logInstance) void loadInstanceLogs(logInstance, n)
              }}
              options={[
                { value: 100, label: '最近 100 行' },
                { value: 200, label: '最近 200 行' },
                { value: 500, label: '最近 500 行' },
              ]}
            />
            <Button
              size="small"
              icon={<ReloadOutlined />}
              loading={logLoading}
              onClick={() => logInstance && void loadInstanceLogs(logInstance, logLines)}
            >
              刷新
            </Button>
          </Space>
        }
      >
        <pre
          className="oh-code-surface"
          style={{
            flex: 1,
            minHeight: 0,
            overflow: 'auto',
            margin: 0,
            padding: 12,
            border: '1px solid var(--oh-code-border)',
            borderRadius: 8,
            whiteSpace: 'pre-wrap',
            wordBreak: 'break-word',
          }}
        >
          {logLoading ? '正在读取日志…' : logText || '（暂无输出日志）'}
        </pre>
      </Drawer>

      {/* L2 Uninstall Runtime Confirm */}
      <DangerConfirmModal
        open={uninstallTarget !== null}
        title={`卸载运行环境 ${uninstallTarget ? `${LANG_LABEL[uninstallTarget.language]} ${uninstallTarget.version}` : ''}？`}
        impact="卸载会移除对应的受管运行时记录或容器镜像引用，依赖此版本的站点或应用可能无法启动。"
        confirmTarget={uninstallTarget?.version}
        okText="确认卸载"
        onCancel={() => setUninstallTarget(null)}
        onConfirm={async () => {
          if (!uninstallTarget) return
          const lease = actions.begin()
          if (!lease.current()) return
          await wave2Api.uninstallServerRuntime(uninstallTarget.server_id, uninstallTarget.id)
          if (!lease.current()) return
          message.success('已卸载运行环境')
          setUninstallTarget(null)
          await loadData()
        }}
      />

      {/* L2 Delete Instance Confirm */}
      <DangerConfirmModal
        open={deleteInstanceTarget !== null}
        title={`删除托管应用 ${deleteInstanceTarget?.name ?? ''}？`}
        impact="将停止并移除托管进程/容器与加密环境变量，但不会删除项目源代码目录。"
        confirmTarget={deleteInstanceTarget?.name}
        okText="确认删除"
        onCancel={() => setDeleteInstanceTarget(null)}
        onConfirm={async () => {
          if (!deleteInstanceTarget) return
          const lease = actions.begin()
          if (!lease.current()) return
          await wave2Api.deleteAppInstance(deleteInstanceTarget.id)
          if (!lease.current()) return
          message.success(`已删除应用 ${deleteInstanceTarget.name}`)
          setDeleteInstanceTarget(null)
          await loadData()
        }}
      />
    </Flex>
  )
}
