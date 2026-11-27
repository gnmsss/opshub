import { useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate } from 'react-router'
import {
  Button,
  Checkbox,
  Collapse,
  Descriptions,
  Dropdown,
  Flex,
  Input,
  InputNumber,
  Segmented,
  Select,
  Spin,
  Typography,
} from 'antd'
import {
  ArrowLeftOutlined,
  ArrowRightOutlined,
  CheckCircleFilled,
  CloseCircleFilled,
  CloudServerOutlined,
  CrownOutlined,
  DatabaseOutlined,
  KeyOutlined,
  LaptopOutlined,
  LoadingOutlined,
  LockOutlined,
  MoonOutlined,
  SafetyCertificateOutlined,
  SunOutlined,
  UserOutlined,
} from '@ant-design/icons'

import { ApiError } from '../api'
import FieldHint from '../components/common/FieldHint'
import IncidentBanner from '../components/common/IncidentBanner'
import OpsHubLogo from '../components/common/OpsHubLogo'
import StatusPill from '../components/common/StatusPill'
import {
  DEFAULT_PUBLIC_BOOTSTRAP,
  fetchPublicBootstrap,
  type PublicBootstrap,
} from '../services/capabilities'
import {
  setupApi,
  type SetupCompleteResult,
  type SetupDBConfigInput,
  type SetupTestDBResult,
} from '../services/setupApi'
import { useOpsHubTheme, type ThemePreference } from '../theme/ThemeProvider'
import {
  canProceedFromSetupStep1,
  canProceedFromSetupStep2,
  evaluatePasswordStrength,
  extractAndStripSetupToken,
  filterSupportedDBDrivers,
  formatSetupDBVersionLabel,
  localizeSetupTestMessage,
  SECRET_KEY_MISMATCH_GUIDANCE,
  SETUP_PASSWORD_POLICY_HINT,
  validateSetupAdminPassword,
  type SupportedSetupDBDriver,
} from '../v21SetupUpgradeLogic.mjs'

type WizardStep = 1 | 2 | 3
type PgInputMode = 'form' | 'dsn'

const INIT_PHASES = [
  '校验一次性口令与数据库连通性',
  '执行数据库 Schema 建表与迁移',
  '创建首位 Owner 管理员并加密落盘 config.yaml (0600)',
  '销毁 Setup Token 并切换至正式服务',
]

function maskPostgresTarget(mode: PgInputMode, host: string, port: number, database: string, user: string, dsn: string): string {
  if (mode === 'dsn') {
    const clean = dsn.trim()
    if (!clean) return '—'
    try {
      const parsed = new URL(clean)
      if (parsed.password) {
        parsed.password = '******'
      }
      return parsed.toString()
    } catch {
      return clean.replace(/password=\S+/gi, 'password=******')
    }
  }
  const h = host.trim() || '127.0.0.1'
  const p = port || 5432
  const d = database.trim() || 'opshub'
  const u = user.trim() || 'opshub'
  return `postgres://${u}:******@${h}:${p}/${d}`
}

export default function SetupPage() {
  const navigate = useNavigate()
  const { preference, resolved, setPreference, applyDefaultPreference } = useOpsHubTheme()

  const [bootLoading, setBootLoading] = useState(true)
  const [bootstrap, setBootstrap] = useState<PublicBootstrap>(DEFAULT_PUBLIC_BOOTSTRAP)
  const [step, setStep] = useState<WizardStep>(1)

  // Step 1: Setup Token + Database
  const [setupToken, setSetupToken] = useState('')
  const [tokenNotice, setTokenNotice] = useState<string | null>(null)
  const [tokenError, setTokenError] = useState<string | null>(null)
  const [driver, setDriver] = useState<SupportedSetupDBDriver>('sqlite')
  const [sqlitePath, setSqlitePath] = useState('')
  const [pgMode, setPgMode] = useState<PgInputMode>('form')
  const [pgHost, setPgHost] = useState('127.0.0.1')
  const [pgPort, setPgPort] = useState<number>(5432)
  const [pgDatabase, setPgDatabase] = useState('opshub')
  const [pgUser, setPgUser] = useState('opshub')
  const [pgPassword, setPgPassword] = useState('')
  const [pgSslMode, setPgSslMode] = useState('prefer')
  const [pgDsn, setPgDsn] = useState('')
  const [testingDb, setTestingDb] = useState(false)
  const [testResult, setTestResult] = useState<SetupTestDBResult | null>(null)
  const [testError, setTestError] = useState<string | null>(null)
  const [adoptExistingData, setAdoptExistingData] = useState(false)

  // Step 2: Admin + Security Baseline + optional EE License
  const [adminUsername, setAdminUsername] = useState('admin')
  const [adminPassword, setAdminPassword] = useState('')
  const [adminPasswordConfirm, setAdminPasswordConfirm] = useState('')
  const [panelName, setPanelName] = useState('OpsHub')
  const [defaultTheme, setDefaultTheme] = useState<ThemePreference>('dark')
  const [licenseToken, setLicenseToken] = useState('')
  const [step2Error, setStep2Error] = useState<string | null>(null)

  // Step 3: Submission + 4-phase live progress + Dual terminal state
  const [submitting, setSubmitting] = useState(false)
  const [phaseIndex, setPhaseIndex] = useState<number>(-1)
  const [submitError, setSubmitError] = useState<string | null>(null)
  const [completeResult, setCompleteResult] = useState<SetupCompleteResult | null>(null)
  const [countdown, setCountdown] = useState<number>(3)
  const [restartPollingSec, setRestartPollingSec] = useState<number>(0)
  const [restartTimedOut, setRestartTimedOut] = useState(false)
  const tokenStrippedRef = useRef(false)

  // Read `?token=` once and immediately strip it from browser URL history to prevent leakage.
  useEffect(() => {
    if (tokenStrippedRef.current) return
    tokenStrippedRef.current = true
    const extracted = extractAndStripSetupToken(
      window.location.search,
      (data, unused, url) => window.history.replaceState(data, unused, url),
      '/setup',
    )
    if (extracted) {
      setSetupToken(extracted)
      setTokenNotice('已自动读取并从地址栏清除一次性初始化口令，防止截屏或历史记录泄露。')
    }
  }, [])

  // Bootstrap guard: redirect to /login if setup is already completed.
  useEffect(() => {
    const controller = new AbortController()
    fetchPublicBootstrap(controller.signal)
      .then((info) => {
        if (!info.setup_required) {
          navigate('/login', { replace: true })
          return
        }
        setBootstrap(info)
        if (info.default_theme) {
          applyDefaultPreference(info.default_theme)
          setDefaultTheme(info.default_theme)
        }
        if (info.brand_name) {
          setPanelName(info.brand_name)
        }
        const drivers = filterSupportedDBDrivers(info.supported_db_drivers)
        setDriver(drivers[0] ?? 'sqlite')
        setBootLoading(false)
      })
      .catch(() => {
        setBootLoading(false)
      })
    return () => controller.abort()
  }, [navigate, applyDefaultPreference])

  useEffect(() => {
    document.title = `首次初始化向导 · ${bootstrap.brand_name || 'OpsHub'}`
  }, [bootstrap.brand_name])

  // Auto-redirect countdown for Terminal State A (restart_required === false).
  useEffect(() => {
    if (!completeResult || completeResult.restart_required) return
    if (countdown <= 0) {
      navigate(completeResult.redirect || '/login', { replace: true })
      return
    }
    const timer = window.setTimeout(() => setCountdown((c) => c - 1), 1000)
    return () => window.clearTimeout(timer)
  }, [completeResult, countdown, navigate])

  // Poll GET /api/public/bootstrap every 1.5s for Terminal State B (restart_required === true).
  useEffect(() => {
    if (!completeResult || !completeResult.restart_required) return
    let alive = true
    const startedAt = Date.now()
    const poll = () => {
      if (!alive) return
      const elapsedSec = Math.floor((Date.now() - startedAt) / 1000)
      setRestartPollingSec(elapsedSec)
      if (elapsedSec >= 30) {
        setRestartTimedOut(true)
      }
      void fetchPublicBootstrap()
        .then((info) => {
          if (!alive) return
          if (!info.setup_required) {
            navigate(completeResult.redirect || '/login', { replace: true })
          }
        })
        .catch(() => {})
    }
    const interval = window.setInterval(poll, 1500)
    return () => {
      alive = false
      window.clearInterval(interval)
    }
  }, [completeResult, navigate])

  const supportedDrivers = useMemo(
    () => filterSupportedDBDrivers(bootstrap.supported_db_drivers),
    [bootstrap.supported_db_drivers],
  )

  const invalidateTest = () => {
    setTestResult(null)
    setTestError(null)
    setAdoptExistingData(false)
  }

  const buildDBInput = (): SetupDBConfigInput => {
    if (driver === 'sqlite') {
      return {
        driver: 'sqlite',
        sqlite_path: sqlitePath.trim() || undefined,
      }
    }
    if (pgMode === 'dsn') {
      return {
        driver: 'postgres',
        dsn: pgDsn.trim(),
      }
    }
    return {
      driver: 'postgres',
      host: pgHost.trim(),
      port: Number(pgPort) || 5432,
      user: pgUser.trim(),
      password: pgPassword,
      database: pgDatabase.trim(),
      sslmode: pgSslMode,
    }
  }

  const handleTestDB = async () => {
    setTokenError(null)
    setTestError(null)
    const cleanToken = setupToken.trim()
    if (!cleanToken) {
      setTokenError('请输入一次性初始化口令（Setup Token）')
      return
    }
    setTestingDb(true)
    try {
      const res = await setupApi.testDB(cleanToken, buildDBInput())
      setTestResult(res)
      if (!res.ok) {
        setTestError(res.message || '数据库连接校验未通过，请核对参数后重试')
      }
    } catch (e) {
      setTestResult(null)
      if (e instanceof ApiError) {
        if (e.code === 'SETUP_ALREADY_COMPLETED' || e.status === 410) {
          navigate('/login', { replace: true })
          return
        }
        if (e.code === 'SETUP_TOKEN_INVALID' || e.status === 403) {
          setTokenError('Setup Token 无效或缺失，请核对服务端控制台或 setup.token 文件中的完整口令（10 分钟最多失败 5 次）')
          return
        }
        if (e.status === 429) {
          setTokenError('失败次数过多，当前 IP 已触发 10 分钟限流保护，请稍后重试')
          return
        }
        setTestError(e.message || '数据库连通性测试失败')
      } else {
        setTestError((e as Error).message || '数据库连通性测试失败')
      }
    } finally {
      setTestingDb(false)
    }
  }

  const hasExistingData = Boolean(
    testResult && (testResult.has_existing_data || testResult.existing_users_count > 0),
  )
  const secretKeyIncompatible = Boolean(hasExistingData && testResult && testResult.secret_key_compatible === false)
  const step1Ready = canProceedFromSetupStep1({
    setupToken,
    testResult,
    adoptExistingData,
  })

  const pwStrength = evaluatePasswordStrength(adminPassword)
  const pwPolicy = validateSetupAdminPassword(adminPassword)
  const step2Ready = canProceedFromSetupStep2({
    adoptExistingData,
    adminUsername,
    adminPassword,
    adminPasswordConfirm,
  })

  const handleAdvanceToStep3 = () => {
    setStep2Error(null)
    if (!adoptExistingData) {
      const userClean = adminUsername.trim()
      if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$/.test(userClean)) {
        setStep2Error('管理员账号需为 2–64 位，以字母或数字开头，可含字母、数字及 . _ -')
        return
      }
      if (!pwPolicy.valid) {
        setStep2Error(pwPolicy.reason)
        return
      }
      if (adminPassword !== adminPasswordConfirm) {
        setStep2Error('两次输入的管理员密码不一致，请重新核对')
        return
      }
    }
    setStep(3)
  }

  const handleCompleteSetup = async () => {
    setSubmitError(null)
    setSubmitting(true)
    setPhaseIndex(0)

    const t1 = window.setTimeout(() => setPhaseIndex((p) => (p < 1 ? 1 : p)), 350)
    const t2 = window.setTimeout(() => setPhaseIndex((p) => (p < 2 ? 2 : p)), 800)

    try {
      const res = await setupApi.complete(setupToken.trim(), {
        database: buildDBInput(),
        admin_username: adoptExistingData ? '' : adminUsername.trim(),
        admin_password: adoptExistingData ? '' : adminPassword,
        panel_name: panelName.trim() || undefined,
        license_token: bootstrap.edition === 'ee' && licenseToken.trim() ? licenseToken.trim() : undefined,
        allow_existing_db: adoptExistingData || undefined,
        adopt_existing_data: adoptExistingData || undefined,
      })
      window.clearTimeout(t1)
      window.clearTimeout(t2)
      setPhaseIndex(INIT_PHASES.length)
      setPreference(defaultTheme)
      setCountdown(3)
      setCompleteResult(res)
    } catch (e) {
      window.clearTimeout(t1)
      window.clearTimeout(t2)
      setPhaseIndex(-1)
      if (e instanceof ApiError) {
        if (e.code === 'SETUP_ALREADY_COMPLETED' || e.status === 410) {
          navigate('/login', { replace: true })
          return
        }
        if (e.code === 'SECRET_KEY_MISMATCH') {
          setSubmitError(SECRET_KEY_MISMATCH_GUIDANCE)
        } else if (e.code === 'SETUP_TOKEN_INVALID' || e.status === 403) {
          setSubmitError('Setup Token 无效，请返回第 1 步核对一次性口令')
        } else if (e.status === 429) {
          setSubmitError('Setup Token 校验失败次数过多，已触发 10 分钟限流保护')
        } else {
          setSubmitError(e.message || '初始化失败，请检查配置后重试')
        }
      } else {
        setSubmitError((e as Error).message || '初始化失败，请检查配置后重试')
      }
    } finally {
      setSubmitting(false)
    }
  }

  if (bootLoading) {
    return <Spin fullscreen />
  }

  return (
    <div className="oh-login-stage">
      <div className="oh-setup-card">
        {/* Top brand bar */}
        <Flex justify="space-between" align="center" wrap="wrap" gap={10} style={{ marginBottom: 20 }}>
          <Flex align="center" gap={10} wrap="wrap">
            <OpsHubLogo
              size={36}
              edition={bootstrap.edition}
            buildEdition={bootstrap.build_edition}
              brandName={bootstrap.brand_name || 'OpsHub'}
              logoSvg={bootstrap.logo_svg}
              hideBadge={bootstrap.hide_badge}
              wordmarkColor="var(--oh-text-primary)"
              onDarkSurface={resolved === 'dark'}
            />
            <StatusPill tone="brand" dot={false} label="Setup Mode · 首次初始化" />
          </Flex>

          <Dropdown
            menu={{
              selectedKeys: [preference],
              items: [
                { key: 'dark', icon: <MoonOutlined />, label: '深石板暗色' },
                { key: 'light', icon: <SunOutlined />, label: '冰川云浅色' },
                { key: 'system', icon: <LaptopOutlined />, label: '跟随系统' },
              ],
              onClick: ({ key }) => setPreference(key as ThemePreference),
            }}
            trigger={['click']}
          >
            <Button
              size="small"
              type="text"
              icon={resolved === 'dark' ? <MoonOutlined /> : <SunOutlined />}
              aria-label="切换主题"
            />
          </Dropdown>
        </Flex>

        {/* 3-Step horizontal bar */}
        <div className="oh-setup-steps" role="list" aria-label="初始化步骤">
          {[
            { idx: 1 as WizardStep, title: '口令与数据库' },
            { idx: 2 as WizardStep, title: '管理员与安全' },
            { idx: 3 as WizardStep, title: '确认并启动' },
          ].map((item) => {
            const isDone = completeResult !== null || step > item.idx
            const isActive = completeResult === null && step === item.idx
            return (
              <div
                key={item.idx}
                role="listitem"
                className={`oh-setup-step${isActive ? ' active' : ''}${isDone ? ' done' : ''}`}
              >
                <span className="oh-setup-step-dot">{isDone ? '✓' : item.idx}</span>
                <span>{item.idx}. {item.title}</span>
              </div>
            )
          })}
        </div>

        {/* STEP 1 */}
        {step === 1 && !completeResult && (
          <Flex vertical gap={16}>
            {/* Setup Token section */}
            <div>
              <Flex justify="space-between" align="center" style={{ marginBottom: 6 }}>
                <Typography.Text strong style={{ fontSize: 13 }}>
                  一次性初始化口令（Setup Token）*
                </Typography.Text>
                <StatusPill tone="ok" dot={false} label="256-bit 防抢注保护" />
              </Flex>
              <Input.Password
                size="large"
                prefix={<KeyOutlined />}
                className="oh-mono"
                value={setupToken}
                onChange={(e) => {
                  setSetupToken(e.target.value)
                  setTokenError(null)
                  invalidateTest()
                }}
                placeholder="粘贴服务端输出的 256-bit Setup Token"
                autoComplete="off"
              />
              <div style={{ marginTop: 6 }}>
                <FieldHint>
                  查看口令：<span className="oh-mono">sudo cat /var/lib/opshub/setup.token</span> 或{' '}
                  <span className="oh-mono">journalctl -u opshub-server</span>（每 IP 10 分钟最多尝试 5 次）
                </FieldHint>
              </div>
              {tokenNotice && (
                <div style={{ marginTop: 6 }}>
                  <StatusPill tone="ok" label={tokenNotice} />
                </div>
              )}
              {tokenError && (
                <div style={{ marginTop: 8 }}>
                  <IncidentBanner severity="error" title={tokenError} dismissible={false} />
                </div>
              )}
            </div>

            {/* DB Engine Cards: strictly driven by supported_db_drivers (sqlite | postgres ONLY) */}
            <div>
              <Typography.Text strong style={{ display: 'block', fontSize: 13, marginBottom: 8 }}>
                选择控制面数据库引擎
              </Typography.Text>
              <div className="oh-db-grid">
                {supportedDrivers.includes('sqlite') && (
                  <button
                    type="button"
                    className={`oh-db-card${driver === 'sqlite' ? ' active' : ''}`}
                    onClick={() => {
                      setDriver('sqlite')
                      invalidateTest()
                    }}
                  >
                    <Flex justify="space-between" align="center" style={{ marginBottom: 6 }}>
                      <Flex align="center" gap={6}>
                        <DatabaseOutlined style={{ color: 'var(--oh-brand)' }} />
                        <strong style={{ fontSize: 14 }}>SQLite</strong>
                      </Flex>
                      <StatusPill tone="ok" dot={false} label="推荐单机 · 零依赖" />
                    </Flex>
                    <Typography.Text style={{ fontSize: 12, color: 'var(--oh-text-secondary)', display: 'block' }}>
                      内置 WAL 轻量数据库，开箱即用，数据目录与文件权限自动收敛 0700 / 0600。
                    </Typography.Text>
                  </button>
                )}

                {supportedDrivers.includes('postgres') && (
                  <button
                    type="button"
                    className={`oh-db-card${driver === 'postgres' ? ' active' : ''}`}
                    onClick={() => {
                      setDriver('postgres')
                      invalidateTest()
                    }}
                  >
                    <Flex justify="space-between" align="center" style={{ marginBottom: 6 }}>
                      <Flex align="center" gap={6}>
                        <CloudServerOutlined style={{ color: 'var(--oh-ee)' }} />
                        <strong style={{ fontSize: 14 }}>PostgreSQL 16+</strong>
                      </Flex>
                      <StatusPill tone="brand" dot={false} label="推荐生产 / HA" />
                    </Flex>
                    <Typography.Text style={{ fontSize: 12, color: 'var(--oh-text-secondary)', display: 'block' }}>
                      连接外置 PostgreSQL 16+，支持多副本高可用选主与事务 DDL 原子回滚保护。
                    </Typography.Text>
                  </button>
                )}
              </div>
            </div>

            {/* Engine-specific form */}
            {driver === 'sqlite' ? (
              <div className="oh-preflight-box">
                <Typography.Text strong style={{ fontSize: 12.5, display: 'block', marginBottom: 6 }}>
                  SQLite 数据文件路径（留空使用默认 &lt;dataDir&gt;/opshub.db）
                </Typography.Text>
                <Input
                  className="oh-mono"
                  value={sqlitePath}
                  onChange={(e) => {
                    setSqlitePath(e.target.value)
                    invalidateTest()
                  }}
                  placeholder="<dataDir>/opshub.db"
                />
                <div style={{ marginTop: 6 }}>
                  <FieldHint>启用 WAL 日志模式与排他迁移锁，升级前自动执行 VACUUM INTO 一致快照。</FieldHint>
                </div>
              </div>
            ) : (
              <div className="oh-preflight-box">
                <Flex justify="space-between" align="center" wrap="wrap" gap={8} style={{ marginBottom: 10 }}>
                  <Typography.Text strong style={{ fontSize: 12.5 }}>
                    PostgreSQL 连接配置
                  </Typography.Text>
                  <Segmented
                    size="small"
                    value={pgMode}
                    onChange={(v) => {
                      setPgMode(v as PgInputMode)
                      invalidateTest()
                    }}
                    options={[
                      { value: 'form', label: '分项填写' },
                      { value: 'dsn', label: '粘贴 DSN' },
                    ]}
                  />
                </Flex>

                {pgMode === 'dsn' ? (
                  <div>
                    <Input.Password
                      className="oh-mono"
                      value={pgDsn}
                      onChange={(e) => {
                        setPgDsn(e.target.value)
                        invalidateTest()
                      }}
                      placeholder="postgres://opshub:password@127.0.0.1:5432/opshub?sslmode=prefer"
                    />
                    <div style={{ marginTop: 6 }}>
                      <FieldHint>DSN 落盘时经 AES-256-GCM 密文存入 config.yaml，绝不明文保存。</FieldHint>
                    </div>
                  </div>
                ) : (
                  <Flex vertical gap={10}>
                    <Flex gap={10} wrap="wrap">
                      <div style={{ flex: '2 1 200px' }}>
                        <Typography.Text style={{ fontSize: 12, display: 'block', marginBottom: 4 }}>主机地址 *</Typography.Text>
                        <Input
                          className="oh-mono"
                          value={pgHost}
                          onChange={(e) => {
                            setPgHost(e.target.value)
                            invalidateTest()
                          }}
                          placeholder="127.0.0.1"
                        />
                      </div>
                      <div style={{ flex: '1 1 110px' }}>
                        <Typography.Text style={{ fontSize: 12, display: 'block', marginBottom: 4 }}>端口 *</Typography.Text>
                        <InputNumber
                          style={{ width: '100%' }}
                          min={1}
                          max={65535}
                          value={pgPort}
                          onChange={(v) => {
                            setPgPort(Number(v) || 5432)
                            invalidateTest()
                          }}
                        />
                      </div>
                    </Flex>
                    <Flex gap={10} wrap="wrap">
                      <div style={{ flex: '1 1 180px' }}>
                        <Typography.Text style={{ fontSize: 12, display: 'block', marginBottom: 4 }}>数据库名 *</Typography.Text>
                        <Input
                          className="oh-mono"
                          value={pgDatabase}
                          onChange={(e) => {
                            setPgDatabase(e.target.value)
                            invalidateTest()
                          }}
                          placeholder="opshub"
                        />
                      </div>
                      <div style={{ flex: '1 1 160px' }}>
                        <Typography.Text style={{ fontSize: 12, display: 'block', marginBottom: 4 }}>SSL 模式</Typography.Text>
                        <Select
                          style={{ width: '100%' }}
                          value={pgSslMode}
                          onChange={(v) => {
                            setPgSslMode(v)
                            invalidateTest()
                          }}
                          options={[
                            { value: 'disable', label: 'disable' },
                            { value: 'prefer', label: 'prefer（推荐）' },
                            { value: 'require', label: 'require' },
                            { value: 'verify-ca', label: 'verify-ca' },
                            { value: 'verify-full', label: 'verify-full' },
                          ]}
                        />
                      </div>
                    </Flex>
                    <Flex gap={10} wrap="wrap">
                      <div style={{ flex: '1 1 180px' }}>
                        <Typography.Text style={{ fontSize: 12, display: 'block', marginBottom: 4 }}>数据库账号 *</Typography.Text>
                        <Input
                          className="oh-mono"
                          value={pgUser}
                          onChange={(e) => {
                            setPgUser(e.target.value)
                            invalidateTest()
                          }}
                          placeholder="opshub"
                        />
                      </div>
                      <div style={{ flex: '1 1 180px' }}>
                        <Typography.Text style={{ fontSize: 12, display: 'block', marginBottom: 4 }}>数据库密码 *</Typography.Text>
                        <Input.Password
                          value={pgPassword}
                          onChange={(e) => {
                            setPgPassword(e.target.value)
                            invalidateTest()
                          }}
                          placeholder="请输入数据库密码"
                        />
                      </div>
                    </Flex>
                    <FieldHint>落盘时经 AES-256-GCM 密文存入 config.yaml，绝不明文保存。</FieldHint>
                  </Flex>
                )}
              </div>
            )}

            {/* Test DB Result feedback */}
            {testError && (
              <IncidentBanner severity="error" title={testError} dismissible={false} />
            )}

            {testResult && testResult.ok && (
              <Flex vertical gap={10}>
                {secretKeyIncompatible ? (
                  <div className="oh-halt-card" role="alert">
                    <Flex align="flex-start" gap={8}>
                      <CloseCircleFilled style={{ color: 'var(--oh-err)', fontSize: 16, marginTop: 2, flexShrink: 0 }} />
                      <Flex vertical gap={4}>
                        <Typography.Text strong style={{ color: 'var(--oh-err)', fontSize: 13 }}>
                          已连通 {formatSetupDBVersionLabel(testResult.driver, testResult.server_version)}，但主加密密钥不兼容（SECRET_KEY_MISMATCH）
                        </Typography.Text>
                        <Typography.Text style={{ fontSize: 12.5, color: 'var(--oh-text-primary)' }}>
                          {SECRET_KEY_MISMATCH_GUIDANCE}
                        </Typography.Text>
                      </Flex>
                    </Flex>
                  </div>
                ) : (
                  <IncidentBanner
                    severity="success"
                    dismissible={false}
                    title={`连通成功 · ${formatSetupDBVersionLabel(testResult.driver, testResult.server_version)} · 读写与建表权限正常`}
                    description={localizeSetupTestMessage(testResult.message)}
                  />
                )}

                {hasExistingData && !secretKeyIncompatible && (
                  <div className="oh-rollback-card">
                    <Flex vertical gap={8}>
                      <Typography.Text strong style={{ fontSize: 12.5, color: 'var(--oh-warn)' }}>
                        检测到目标库已有 OpsHub 数据（共 {testResult.existing_users_count} 个账号），主密钥兼容性校验通过 ✓
                      </Typography.Text>
                      <Checkbox
                        checked={adoptExistingData}
                        onChange={(e) => setAdoptExistingData(e.target.checked)}
                      >
                        确认接管既有 OpsHub 数据库（跳过新建管理员，直接复用原账号与历史数据）
                      </Checkbox>
                    </Flex>
                  </div>
                )}
              </Flex>
            )}

            {/* Step 1 Footer */}
            <Flex justify="space-between" align="center" wrap="wrap" gap={10} style={{ marginTop: 4 }}>
              <Button loading={testingDb} onClick={() => void handleTestDB()}>
                测试数据库连接
              </Button>
              <Button
                type="primary"
                icon={<ArrowRightOutlined />}
                iconPosition="end"
                disabled={!step1Ready}
                onClick={() => setStep(2)}
              >
                下一步：设置管理员
              </Button>
            </Flex>
          </Flex>
        )}

        {/* STEP 2 */}
        {step === 2 && !completeResult && (
          <Flex vertical gap={16}>
            {adoptExistingData ? (
              <div className="oh-rollback-card">
                <Typography.Text strong style={{ display: 'block', marginBottom: 4 }}>
                  已选择接管既有数据库模式
                </Typography.Text>
                <Typography.Text style={{ fontSize: 12.5, color: 'var(--oh-text-secondary)' }}>
                  系统将保留目标库中的既有管理员账号与全部业务资产，跳过创建新管理员步骤。
                </Typography.Text>
              </div>
            ) : (
              <Flex vertical gap={12}>
                <div>
                  <Typography.Text strong style={{ fontSize: 12.5, display: 'block', marginBottom: 4 }}>
                    超级管理员账号（Owner）*
                  </Typography.Text>
                  <Input
                    size="large"
                    prefix={<UserOutlined />}
                    className="oh-mono"
                    value={adminUsername}
                    onChange={(e) => {
                      setAdminUsername(e.target.value)
                      setStep2Error(null)
                    }}
                    placeholder="admin"
                    autoComplete="username"
                  />
                </div>

                <Flex gap={12} wrap="wrap">
                  <div style={{ flex: '1 1 240px' }}>
                    <Typography.Text strong style={{ fontSize: 12.5, display: 'block', marginBottom: 4 }}>
                      管理员密码（至少 10 位，含大小写字母与数字）*
                    </Typography.Text>
                    <Input.Password
                      size="large"
                      prefix={<LockOutlined />}
                      value={adminPassword}
                      onChange={(e) => {
                        setAdminPassword(e.target.value)
                        setStep2Error(null)
                      }}
                      placeholder={SETUP_PASSWORD_POLICY_HINT}
                      autoComplete="new-password"
                    />
                    <div className="oh-pw-meter" aria-label="密码强度">
                      {[1, 2, 3, 4].map((seg) => (
                        <div
                          key={seg}
                          className={`oh-pw-seg${pwStrength.score >= seg ? ` tone-${pwStrength.tone}` : ''}`}
                        />
                      ))}
                    </div>
                    <Flex justify="space-between" gap={8} wrap="wrap" style={{ marginTop: 4, fontSize: 11.5, color: 'var(--oh-text-muted)' }}>
                      <span>密码强度：{pwStrength.label}</span>
                      <span style={{ color: adminPassword && !pwPolicy.valid ? 'var(--oh-err)' : 'var(--oh-text-muted)' }}>
                        {SETUP_PASSWORD_POLICY_HINT}
                      </span>
                    </Flex>
                  </div>

                  <div style={{ flex: '1 1 240px' }}>
                    <Typography.Text strong style={{ fontSize: 12.5, display: 'block', marginBottom: 4 }}>
                      确认密码 *
                    </Typography.Text>
                    <Input.Password
                      size="large"
                      prefix={<LockOutlined />}
                      value={adminPasswordConfirm}
                      onChange={(e) => {
                        setAdminPasswordConfirm(e.target.value)
                        setStep2Error(null)
                      }}
                      placeholder="请再次输入密码"
                      autoComplete="new-password"
                    />
                  </div>
                </Flex>
              </Flex>
            )}

            {/* Panel Name & Default Theme */}
            <Flex gap={12} wrap="wrap">
              <div style={{ flex: '1 1 240px' }}>
                <Typography.Text strong style={{ fontSize: 12.5, display: 'block', marginBottom: 4 }}>
                  控制台名称（可选）
                </Typography.Text>
                <Input
                  value={panelName}
                  onChange={(e) => setPanelName(e.target.value)}
                  placeholder="OpsHub"
                  maxLength={64}
                />
              </div>
              <div style={{ flex: '1 1 200px' }}>
                <Typography.Text strong style={{ fontSize: 12.5, display: 'block', marginBottom: 4 }}>
                  默认外观主题
                </Typography.Text>
                <Select
                  style={{ width: '100%' }}
                  value={defaultTheme}
                  onChange={(v) => {
                    setDefaultTheme(v as ThemePreference)
                    setPreference(v as ThemePreference)
                  }}
                  options={[
                    { value: 'dark', label: '深石板暗色（默认）' },
                    { value: 'light', label: '冰川云浅色' },
                    { value: 'system', label: '跟随系统' },
                  ]}
                />
              </div>
            </Flex>

            {/* EE-only collapsible offline License import */}
            {bootstrap.edition === 'ee' && (
              <Collapse
                size="small"
                items={[
                  {
                    key: 'ee-license',
                    label: (
                      <Flex align="center" gap={6}>
                        <CrownOutlined style={{ color: 'var(--oh-ee)' }} />
                        <span>可选：导入离线企业版 License（.lic，也可初始化后在系统设置中激活）</span>
                      </Flex>
                    ),
                    children: (
                      <Flex vertical gap={8}>
                        <Input.TextArea
                          rows={3}
                          className="oh-mono"
                          value={licenseToken}
                          onChange={(e) => setLicenseToken(e.target.value)}
                          placeholder="粘贴 opshub-lic-v1.<payload>.<signature> 离线授权文本…"
                        />
                        <FieldHint>提交初始化时同步执行本地 Ed25519 验签，无需外网连线。</FieldHint>
                      </Flex>
                    ),
                  },
                ]}
              />
            )}

            {step2Error && <IncidentBanner severity="error" title={step2Error} dismissible={false} />}

            <Flex justify="space-between" align="center" wrap="wrap" gap={10} style={{ marginTop: 4 }}>
              <Button icon={<ArrowLeftOutlined />} onClick={() => setStep(1)}>
                上一步
              </Button>
              <Button
                type="primary"
                icon={<ArrowRightOutlined />}
                iconPosition="end"
                disabled={!step2Ready}
                onClick={handleAdvanceToStep3}
              >
                下一步：核对摘要
              </Button>
            </Flex>
          </Flex>
        )}

        {/* STEP 3: Summary + 4-phase progress + Dual Terminal State */}
        {step === 3 && (
          <Flex vertical gap={16}>
            {!completeResult && (
              <>
                <Descriptions
                  size="small"
                  bordered
                  column={{ xs: 1, sm: 2 }}
                  items={[
                    {
                      key: 'driver',
                      label: '数据库引擎',
                      children: (
                        <StatusPill
                          tone={driver === 'postgres' ? 'brand' : 'ok'}
                          dot={false}
                          label={driver === 'postgres' ? 'PostgreSQL 16+' : 'SQLite（WAL）'}
                        />
                      ),
                    },
                    {
                      key: 'target',
                      label: '脱敏目标地址',
                      children: (
                        <span className="oh-mono" style={{ wordBreak: 'break-all', fontSize: 12 }}>
                          {driver === 'sqlite'
                            ? sqlitePath.trim() || '<dataDir>/opshub.db'
                            : maskPostgresTarget(pgMode, pgHost, pgPort, pgDatabase, pgUser, pgDsn)}
                        </span>
                      ),
                    },
                    {
                      key: 'admin',
                      label: '超级管理员',
                      children: adoptExistingData ? (
                        <StatusPill tone="warn" dot={false} label="接管既有数据库账号" />
                      ) : (
                        <span className="oh-mono">{adminUsername.trim()}</span>
                      ),
                    },
                    {
                      key: 'panel',
                      label: '控制台名称',
                      children: panelName.trim() || 'OpsHub',
                    },
                    ...(bootstrap.edition === 'ee'
                      ? [
                          {
                            key: 'ee_lic',
                            label: 'EE 离线 License',
                            children: licenseToken.trim() ? (
                              <StatusPill tone="ee" dot={false} label="已附带离线 License，初始化时验签" />
                            ) : (
                              '暂不导入（稍后在系统设置中激活）'
                            ),
                          },
                        ]
                      : []),
                  ]}
                />

                {/* 4-step live initialization status */}
                <div className="oh-preflight-box">
                  <Flex vertical gap={8}>
                    {INIT_PHASES.map((label, idx) => {
                      const done = phaseIndex > idx
                      const running = submitting && phaseIndex === idx
                      return (
                        <Flex key={label} align="center" gap={8} style={{ fontSize: 12.5 }}>
                          {done ? (
                            <CheckCircleFilled style={{ color: 'var(--oh-step-done)' }} />
                          ) : running ? (
                            <LoadingOutlined style={{ color: 'var(--oh-brand)' }} />
                          ) : (
                            <span
                              style={{
                                width: 14,
                                height: 14,
                                borderRadius: '50%',
                                border: '1.5px solid var(--oh-border-strong)',
                                display: 'inline-block',
                              }}
                            />
                          )}
                          <span
                            style={{
                              color: done || running ? 'var(--oh-text-primary)' : 'var(--oh-text-muted)',
                              fontWeight: running ? 600 : 400,
                            }}
                          >
                            {idx + 1}. {label}
                          </span>
                        </Flex>
                      )
                    })}
                  </Flex>
                </div>

                {submitError && <IncidentBanner severity="error" title={submitError} dismissible={false} />}

                <Flex justify="space-between" align="center" wrap="wrap" gap={10}>
                  <Button icon={<ArrowLeftOutlined />} disabled={submitting} onClick={() => setStep(2)}>
                    返回修改
                  </Button>
                  <Button
                    type="primary"
                    icon={<SafetyCertificateOutlined />}
                    loading={submitting}
                    onClick={() => void handleCompleteSetup()}
                  >
                    完成初始化并启动控制台
                  </Button>
                </Flex>
              </>
            )}

            {/* Terminal State A: restart_required === false (in-process SwappableHandler hot-switch) */}
            {completeResult && !completeResult.restart_required && (
              <Flex vertical align="center" gap={12} style={{ padding: '16px 8px', textAlign: 'center' }}>
                <CheckCircleFilled style={{ fontSize: 44, color: 'var(--oh-step-done)' }} />
                <Typography.Title level={4} style={{ margin: 0 }}>
                  初始化完成，控制台已就绪
                </Typography.Title>
                <Typography.Text style={{ color: 'var(--oh-text-secondary)', fontSize: 13 }}>
                  Setup 接口已永久锁定，配置文件已以 0600 权限安全落盘，已自动热切换至正式控制面。
                </Typography.Text>
                <Button
                  type="primary"
                  size="large"
                  onClick={() => navigate(completeResult.redirect || '/login', { replace: true })}
                >
                  立即进入登录页（{countdown}s 后自动跳转）
                </Button>
              </Flex>
            )}

            {/* Terminal State B: restart_required === true (port/TLS restart polling) */}
            {completeResult && completeResult.restart_required && (
              <Flex vertical align="center" gap={12} style={{ padding: '16px 8px', textAlign: 'center' }}>
                <LoadingOutlined style={{ fontSize: 40, color: 'var(--oh-brand)' }} />
                <Typography.Title level={4} style={{ margin: 0 }}>
                  配置已生效，正在等待服务重新拉起…
                </Typography.Title>
                <Typography.Text style={{ color: 'var(--oh-text-secondary)', fontSize: 13 }}>
                  已每 1.5s 自动探活 <span className="oh-mono">/api/public/bootstrap</span>（已等待{' '}
                  <span className="oh-tabular">{restartPollingSec}s</span>），服务恢复后将自动跳转登录页。
                </Typography.Text>
                {restartTimedOut && (
                  <IncidentBanner
                    severity="warning"
                    dismissible={false}
                    title="等待服务重启超过 30 秒"
                    description="若您修改了监听端口或启用了 HTTPS 域名，请使用新地址访问控制台。"
                    action={
                      <Button size="small" onClick={() => navigate(completeResult.redirect || '/login', { replace: true })}>
                        前往登录页
                      </Button>
                    }
                  />
                )}
              </Flex>
            )}
          </Flex>
        )}
      </div>
    </div>
  )
}
