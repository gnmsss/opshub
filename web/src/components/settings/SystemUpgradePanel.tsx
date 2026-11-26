import { useCallback, useEffect, useRef, useState } from 'react'
import {
  App,
  Button,
  Card,
  Col,
  Drawer,
  Flex,
  Input,
  Modal,
  Row,
  Switch,
  Table,
  Tooltip,
  Typography,
} from 'antd'
import {
  CheckCircleFilled,
  CloseCircleFilled,
  CloudDownloadOutlined,
  CopyOutlined,
  FileTextOutlined,
  LoadingOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  UploadOutlined,
  WarningFilled,
} from '@ant-design/icons'
import dayjs from 'dayjs'

import { ApiError } from '../../api'
import FieldHint from '../common/FieldHint'
import StatusPill from '../common/StatusPill'
import UpgradeConfirmDrawer from './UpgradeConfirmDrawer'
import {
  notifyUpgradeStatusUpdated,
  sysupgradeApi,
  type PreflightResult,
  type UpgradeHistoryEntry,
  type UpgradeManifest,
  type UpgradeStatusResponse,
  type VerificationResult,
} from '../../services/sysupgradeApi'
import {
  canManageUpgrades,
  evaluateUpgradeStageStates,
  formatDBDriverLabel,
  getUpgradeStateMeta,
  getUpgradeTerminalStageLabel,
  hasAvailableUpgrade,
  parsePubkeyMismatchDetails,
  RESET_HALTED_CONFIRM_PHRASE,
} from '../../v21SetupUpgradeLogic.mjs'

interface Props {
  edition: 'ce' | 'ee'
  actorRole: string
  actorPermissions: string[]
  checkUpdatesEnabled: boolean
  savingCheckUpdates?: boolean
  onToggleCheckUpdates: (enabled: boolean) => Promise<void> | void
}

const FIVE_STAGES = [
  { idx: 1, title: '下载与五重验签' },
  { idx: 2, title: '停写屏障与一致快照' },
  { idx: 3, title: '原子替换与数据库迁移' },
  { idx: 4, title: '拉起新版与 45s 探活' },
  { idx: 5, title: '终态确认' },
]

function formatDurationMs(ms?: number): string {
  if (!ms || ms <= 0) return '—'
  if (ms < 1000) return `${ms} ms`
  return `${(ms / 1000).toFixed(1)} s`
}

function formatTime(iso?: string): string {
  if (!iso) return '—'
  const d = dayjs(iso)
  return d.isValid() ? d.format('YYYY-MM-DD HH:mm:ss') : iso
}

function truncateFP(fp?: string): string {
  const s = (fp || '').trim()
  if (s.length <= 16) return s || '—'
  return `${s.slice(0, 8)}…${s.slice(-6)}`
}

export default function SystemUpgradePanel({
  edition,
  actorRole,
  actorPermissions,
  checkUpdatesEnabled,
  savingCheckUpdates = false,
  onToggleCheckUpdates,
}: Props) {
  const { message } = App.useApp()
  const canWrite = canManageUpgrades(actorRole, actorPermissions)
  const isEE = edition === 'ee'

  const [statusData, setStatusData] = useState<UpgradeStatusResponse | null>(null)
  const [history, setHistory] = useState<UpgradeHistoryEntry[]>([])
  const [loadingStatus, setLoadingStatus] = useState(false)
  const [checking, setChecking] = useState(false)
  const [customManifestURL, setCustomManifestURL] = useState('')

  // Confirm Drawer state
  const [confirmOpen, setConfirmOpen] = useState(false)
  const [confirmSource, setConfirmSource] = useState<'online' | 'offline'>('online')
  const [confirmStagedID, setConfirmStagedID] = useState<string | undefined>(undefined)
  const [confirmManifest, setConfirmManifest] = useState<UpgradeManifest | null>(null)
  const [confirmVerification, setConfirmVerification] = useState<VerificationResult | null>(null)
  const [confirmPreflight, setConfirmPreflight] = useState<PreflightResult | null>(null)
  const [preflightLoading, setPreflightLoading] = useState(false)
  const [startingUpgrade, setStartingUpgrade] = useState(false)

  // Offline upload modal state
  const [uploadModalOpen, setUploadModalOpen] = useState(false)
  const [archiveFile, setArchiveFile] = useState<File | null>(null)
  const [manifestFile, setManifestFile] = useState<File | null>(null)
  const [sigFile, setSigFile] = useState<File | null>(null)
  const [uploading, setUploading] = useState(false)

  // Live probe countdown + reconnect state
  const [probingElapsedSec, setProbingElapsedSec] = useState(0)
  const [reconnecting, setReconnecting] = useState(false)
  const probingStartRef = useRef<number | null>(null)

  // Log & Reset-Halted modals
  const [logDrawerEntry, setLogDrawerEntry] = useState<{ title: string; logs: string[] } | null>(null)
  const [resetHaltedOpen, setResetHaltedOpen] = useState(false)
  const [resetPhrase, setResetPhrase] = useState('')
  const [resetNote, setResetNote] = useState('')
  const [resetSubmitting, setResetSubmitting] = useState(false)

  const copyText = (text: string, label: string) => {
    void navigator.clipboard?.writeText(text).then(
      () => message.success(`已复制${label}`),
      () => message.warning('剪贴板不可用，请手动选择复制'),
    )
  }

  const loadStatusAndHistory = useCallback(async (silent = false) => {
    if (!silent) setLoadingStatus(true)
    try {
      const [stRes, histRes] = await Promise.all([
        sysupgradeApi.status(),
        sysupgradeApi.history().catch(() => ({ history: [] })),
      ])
      setStatusData(stRes)
      notifyUpgradeStatusUpdated(hasAvailableUpgrade(stRes))
      setHistory(Array.isArray(histRes.history) ? histRes.history : [])
      setReconnecting(false)
    } catch {
      if (silent) {
        setReconnecting(true)
      }
    } finally {
      if (!silent) setLoadingStatus(false)
    }
  }, [])

  useEffect(() => {
    void loadStatusAndHistory(false)
  }, [loadStatusAndHistory])

  const activeState = statusData?.state?.state ?? 'IDLE'
  const stateMeta = getUpgradeStateMeta(activeState)

  // Poll GET /api/system/upgrade/status every 1.5s while upgrade/rollback is active or reconnecting.
  useEffect(() => {
    if (!stateMeta.active && !reconnecting) {
      probingStartRef.current = null
      setProbingElapsedSec(0)
      return
    }
    if (activeState === 'STARTING_AND_PROBING' && probingStartRef.current === null) {
      probingStartRef.current = Date.now()
    }
    const timer = window.setInterval(() => {
      if (activeState === 'STARTING_AND_PROBING' && probingStartRef.current !== null) {
        setProbingElapsedSec(Math.min(45, Math.floor((Date.now() - probingStartRef.current) / 1000)))
      }
      void loadStatusAndHistory(true)
    }, 1500)
    return () => window.clearInterval(timer)
  }, [stateMeta.active, reconnecting, activeState, loadStatusAndHistory])

  const handleManualCheck = async () => {
    setChecking(true)
    try {
      const res = await sysupgradeApi.check(customManifestURL)
      notifyUpgradeStatusUpdated(Boolean(res.update_available))
      await loadStatusAndHistory(true)
      if (res.update_available) {
        message.success(`发现新版本 ${res.latest_version}（Ed25519 验签通过）`)
      } else {
        message.info(`当前 ${res.current_version} 已是最新稳定版本`)
      }
    } catch (e) {
      message.error((e as Error).message || '检查更新失败')
    } finally {
      setChecking(false)
    }
  }

  const openConfirmFromPubkeyMismatch = (source: 'online' | 'offline', e: ApiError) => {
    const parsed = parsePubkeyMismatchDetails(e.details, {
      manifest: source === 'online' ? (statusData?.latest_release?.manifest ?? null) : null,
      currentFingerprint: statusData?.license_public_key_fingerprint,
      dbDriver: statusData?.db_driver || 'sqlite',
      isHAMode: Boolean(statusData?.is_ha_mode),
      message: e.message,
    })
    setConfirmSource(source)
    setConfirmStagedID(parsed.staged_id)
    setConfirmManifest((parsed.manifest as UpgradeManifest | null) ?? null)
    setConfirmVerification(parsed.verification as VerificationResult)
    setConfirmPreflight(parsed.preflight as PreflightResult)
    setConfirmOpen(true)
  }

  const handleOpenOnlinePreflight = async () => {
    setPreflightLoading(true)
    try {
      const res = await sysupgradeApi.preflight({
        source: 'online',
        manifest_url: customManifestURL.trim() || undefined,
      })
      setConfirmSource('online')
      setConfirmStagedID(res.staged_id)
      setConfirmManifest(res.manifest ?? statusData?.latest_release?.manifest ?? null)
      setConfirmVerification(res.verification)
      setConfirmPreflight(res.preflight)
      setConfirmOpen(true)
    } catch (e) {
      if (e instanceof ApiError && e.code === 'UPGRADE_PUBKEY_MISMATCH') {
        openConfirmFromPubkeyMismatch('online', e)
        return
      }
      message.error((e as Error).message || '升级前预检失败')
    } finally {
      setPreflightLoading(false)
    }
  }

  const handleUploadOffline = async () => {
    if (!archiveFile || !manifestFile || !sigFile) {
      message.warning('请同时选择升级包 (.tar.gz)、manifest.json 与 manifest.json.sig 三个文件')
      return
    }
    setUploading(true)
    try {
      const fd = new FormData()
      fd.append('package', archiveFile)
      fd.append('manifest', manifestFile)
      fd.append('signature', sigFile)
      const res = await sysupgradeApi.upload(fd)
      setUploadModalOpen(false)
      setArchiveFile(null)
      setManifestFile(null)
      setSigFile(null)
      setConfirmSource('offline')
      setConfirmStagedID(res.staged_id)
      setConfirmManifest(res.manifest)
      setConfirmVerification(res.verification)
      setConfirmPreflight(res.preflight)
      setConfirmOpen(true)
    } catch (e) {
      if (e instanceof ApiError && e.code === 'UPGRADE_PUBKEY_MISMATCH') {
        setUploadModalOpen(false)
        setArchiveFile(null)
        setManifestFile(null)
        setSigFile(null)
        openConfirmFromPubkeyMismatch('offline', e)
        return
      }
      message.error((e as Error).message || '离线升级包验签或解压失败')
    } finally {
      setUploading(false)
    }
  }

  const handleConfirmStartUpgrade = async (opts: {
    allowPubkeyRotation: boolean
    confirmRotationPhrase: string
  }) => {
    setStartingUpgrade(true)
    try {
      const st = await sysupgradeApi.start({
        source: confirmSource,
        staged_id: confirmStagedID,
        manifest_url: confirmSource === 'online' ? customManifestURL.trim() || undefined : undefined,
        allow_pubkey_rotation: opts.allowPubkeyRotation || undefined,
        confirm_rotation_phrase: opts.allowPubkeyRotation ? opts.confirmRotationPhrase : undefined,
      })
      setConfirmOpen(false)
      setStatusData((prev) => (prev ? { ...prev, maintenance_mode: true, state: st } : prev))
      message.success('已创建升级任务并移交独立监督器守护执行')
    } catch (e) {
      message.error((e as Error).message || '启动升级失败')
    } finally {
      setStartingUpgrade(false)
    }
  }

  const handleResetHalted = async () => {
    if (resetPhrase.trim() !== RESET_HALTED_CONFIRM_PHRASE) {
      message.warning(`请准确输入确认词 ${RESET_HALTED_CONFIRM_PHRASE}`)
      return
    }
    setResetSubmitting(true)
    try {
      await sysupgradeApi.resetHalted({
        confirm_phrase: resetPhrase.trim(),
        note: resetNote.trim() || undefined,
      })
      message.success('已解除停机诊断态并恢复就绪状态')
      setResetHaltedOpen(false)
      setResetPhrase('')
      setResetNote('')
      await loadStatusAndHistory(false)
    } catch (e) {
      message.error((e as Error).message || '解除停机态失败')
    } finally {
      setResetSubmitting(false)
    }
  }

  const latest = statusData?.latest_release
  const curState = statusData?.state
  const osArch = statusData ? `${statusData.os}/${statusData.arch}` : '—'

  return (
    <Flex vertical gap={16}>
      {/* Live 9-state upgrade / rollback monitor card */}
      {curState && curState.state !== 'IDLE' && (
        <Card
          size="small"
          title={
            <Flex align="center" gap={8} wrap="wrap">
              <span>控制面升级与回滚守护状态</span>
              <StatusPill tone={stateMeta.tone} label={stateMeta.label} />
              {reconnecting && <StatusPill tone="warn" label="服务重启重连中…" />}
            </Flex>
          }
          extra={
            <Button size="small" icon={<ReloadOutlined />} onClick={() => void loadStatusAndHistory(false)}>
              刷新状态
            </Button>
          }
        >
          <Flex vertical gap={14}>
            {/* 5-Stage timeline */}
            <Flex gap={8} wrap="wrap">
              {(() => {
                const stageStates = evaluateUpgradeStageStates(curState)
                return FIVE_STAGES.map((stage) => {
                  const st = stageStates.find((s) => s.idx === stage.idx)?.status ?? 'pending'
                  const cls = st !== 'pending' ? ` ${st}` : ''
                  return (
                    <div
                      key={stage.idx}
                      className={`oh-setup-step${cls}`}
                      style={{ flex: '1 1 140px' }}
                    >
                      <span className="oh-setup-step-dot">
                        {st === 'done'
                          ? '✓'
                          : st === 'active'
                            ? <LoadingOutlined />
                            : st === 'error'
                              ? '✕'
                              : st === 'warn'
                                ? '↺'
                                : stage.idx}
                      </span>
                      <span>{stage.idx === 5 ? getUpgradeTerminalStageLabel(curState.state) : stage.title}</span>
                    </div>
                  )
                })
              })()}
            </Flex>

            {/* Active 45s Watchdog countdown */}
            {curState.state === 'STARTING_AND_PROBING' && (
              <div className="oh-preflight-box">
                <Flex justify="space-between" align="center" wrap="wrap" gap={8}>
                  <Flex align="center" gap={8}>
                    <LoadingOutlined style={{ color: 'var(--oh-brand)' }} />
                    <Typography.Text strong style={{ fontSize: 12.5 }}>
                      独立监督器正在探活新版本（进程存活 / Bootstrap 200 / 版本核对 / DB 读自检）
                    </Typography.Text>
                  </Flex>
                  <StatusPill tone="brand" mono label={`探活中 ${probingElapsedSec}s / 45s`} />
                </Flex>
              </div>
            )}

            {/* ROLLING_BACK active indicator */}
            {curState.state === 'ROLLING_BACK' && (
              <div className="oh-rollback-card">
                <Flex align="center" gap={8}>
                  <LoadingOutlined style={{ color: 'var(--oh-warn)' }} />
                  <Typography.Text strong style={{ fontSize: 12.5 }}>
                    正在执行自动回滚：停止异常新版 → 还原 opshub-server.prev 与配置 → 恢复升级前数据库快照 → 重启旧版并 30s 探活
                  </Typography.Text>
                </Flex>
              </div>
            )}

            {/* Terminal A: COMMITTED */}
            {curState.state === 'COMMITTED' && (
              <div className="oh-preflight-box" style={{ borderColor: 'var(--oh-step-done)' }}>
                <Flex justify="space-between" align="center" wrap="wrap" gap={12}>
                  <Flex align="flex-start" gap={10}>
                    <CheckCircleFilled style={{ color: 'var(--oh-step-done)', fontSize: 22, marginTop: 2 }} />
                    <Flex vertical gap={4}>
                      <Typography.Text strong style={{ fontSize: 14 }}>
                        已成功升级至 {curState.target_version || statusData?.current_version}
                      </Typography.Text>
                      <Typography.Text style={{ fontSize: 12.5, color: 'var(--oh-text-secondary)' }}>
                        耗时 {formatDurationMs(curState.duration_ms)} · 升级前快照已归档保留（默认保留最近 3 次）：
                        <span className="oh-mono">{curState.backup_dir || '—'}</span>
                      </Typography.Text>
                      <FieldHint>
                        提示：控制面已完成更新，您可在「服务器资产」页面按需批量更新受管主机上的 Agent。
                      </FieldHint>
                    </Flex>
                  </Flex>
                  <Button type="primary" onClick={() => window.location.reload()}>
                    刷新进入新版本
                  </Button>
                </Flex>
              </div>
            )}

            {/* Terminal B: ROLLED_BACK */}
            {curState.state === 'ROLLED_BACK' && (
              <div className="oh-rollback-card">
                <Flex vertical gap={10}>
                  <Flex justify="space-between" align="flex-start" wrap="wrap" gap={10}>
                    <Flex align="flex-start" gap={8}>
                      <WarningFilled style={{ color: 'var(--oh-warn)', fontSize: 20, marginTop: 2 }} />
                      <Flex vertical gap={4}>
                        <Typography.Text strong style={{ fontSize: 14 }}>
                          升级失败，已自动安全回滚至原版本 {curState.from_version || statusData?.current_version} 且数据库已恢复
                        </Typography.Text>
                        <Typography.Text style={{ fontSize: 12.5, color: 'var(--oh-text-secondary)' }}>
                          程序二进制、配置与数据库已恢复至升级前一致态，业务数据零损坏。失败原因：{curState.error || '请展开诊断日志查看详情'}
                        </Typography.Text>
                      </Flex>
                    </Flex>
                    <Flex gap={8}>
                      {curState.logs && curState.logs.length > 0 && (
                        <>
                          <Button
                            size="small"
                            icon={<CopyOutlined />}
                            onClick={() => copyText(curState.logs!.join('\n'), '脱敏诊断日志')}
                          >
                            复制日志
                          </Button>
                          <Button
                            size="small"
                            icon={<FileTextOutlined />}
                            onClick={() =>
                              setLogDrawerEntry({
                                title: `升级回滚诊断日志 (${curState.upgrade_id})`,
                                logs: curState.logs ?? [],
                              })
                            }
                          >
                            展开诊断日志
                          </Button>
                        </>
                      )}
                    </Flex>
                  </Flex>
                </Flex>
              </div>
            )}

            {/* Terminal C: ROLLBACK_FAILED_HALTED */}
            {curState.state === 'ROLLBACK_FAILED_HALTED' && (
              <div className="oh-halt-card" role="alert">
                <Flex vertical gap={12}>
                  <Flex align="flex-start" gap={8}>
                    <CloseCircleFilled style={{ color: 'var(--oh-err)', fontSize: 22, marginTop: 2, flexShrink: 0 }} />
                    <Flex vertical gap={4}>
                      <Typography.Text strong style={{ color: 'var(--oh-err)', fontSize: 14 }}>
                        紧急停机保护：自动回滚未完成，已阻断服务启动防止脏写
                      </Typography.Text>
                      <Typography.Text style={{ fontSize: 12.5, color: 'var(--oh-text-primary)' }}>
                        原始升级错误：{curState.error || '未知错误'}
                      </Typography.Text>
                      <Typography.Text style={{ fontSize: 12.5, color: 'var(--oh-err)' }}>
                        回滚失败原因：{curState.rollback_error || '快照校验或恢复失败'}
                      </Typography.Text>
                      <Typography.Text style={{ fontSize: 12, color: 'var(--oh-text-secondary)' }}>
                        升级前备份目录已完整保留（绝不自动清理）：<span className="oh-mono">{curState.backup_dir || '—'}</span>
                      </Typography.Text>
                    </Flex>
                  </Flex>

                  {curState.manual_recovery_commands && curState.manual_recovery_commands.length > 0 && (
                    <div>
                      <Flex justify="space-between" align="center" style={{ marginBottom: 6 }}>
                        <Typography.Text strong style={{ fontSize: 12.5 }}>
                          人工恢复命令（基于已保留备份绝对路径）
                        </Typography.Text>
                        <Button
                          size="small"
                          icon={<CopyOutlined />}
                          onClick={() =>
                            copyText(curState.manual_recovery_commands!.join('\n'), '人工恢复命令')
                          }
                        >
                          一键复制命令
                        </Button>
                      </Flex>
                      <pre
                        className="oh-code-surface"
                        style={{
                          margin: 0,
                          padding: '10px 12px',
                          whiteSpace: 'pre-wrap',
                          overflowWrap: 'anywhere',
                          wordBreak: 'break-word',
                        }}
                      >
                        {curState.manual_recovery_commands.join('\n')}
                      </pre>
                    </div>
                  )}

                  {canWrite && (
                    <Flex justify="end">
                      <Button danger onClick={() => setResetHaltedOpen(true)}>
                        确认已人工修复并解除停机态
                      </Button>
                    </Flex>
                  )}
                </Flex>
              </div>
            )}
          </Flex>
        </Card>
      )}

      {/* Main dual-column card: Version Status & Update Trigger + Update Source & 5-Gate Summary */}
      <Row gutter={[16, 16]}>
        <Col xs={24} lg={13}>
          <Card
            size="small"
            loading={loadingStatus && !statusData}
            title={
              <Flex align="center" gap={8} wrap="wrap">
                <span>控制面在线 / 离线更新</span>
                <StatusPill tone={isEE ? 'ee' : 'ok'} dot={false} label={`当前 ${statusData?.current_version || '—'}`} mono />
                <StatusPill tone="neutral" dot={false} label={osArch} mono />
                {statusData?.db_driver && (
                  <StatusPill tone="brand" dot={false} label={`DB: ${formatDBDriverLabel(statusData.db_driver)}`} mono />
                )}
              </Flex>
            }
            extra={
              canWrite ? (
                <Button
                  size="small"
                  icon={<ReloadOutlined />}
                  loading={checking}
                  onClick={() => void handleManualCheck()}
                >
                  检查更新
                </Button>
              ) : (
                <StatusPill tone="neutral" dot={false} label="只读视图" />
              )
            }
          >
            <Flex vertical gap={12}>
              {/* EE production License public key fingerprint pill */}
              {isEE && statusData?.license_public_key_fingerprint && (
                <Flex align="center" gap={8} wrap="wrap">
                  <Tooltip title={statusData.license_public_key_fingerprint}>
                    <span>
                      <StatusPill
                        tone="ee"
                        dot={false}
                        mono
                        label={`License 公钥指纹: ${truncateFP(statusData.license_public_key_fingerprint)}`}
                      />
                    </span>
                  </Tooltip>
                  <Button
                    size="small"
                    type="text"
                    icon={<CopyOutlined />}
                    onClick={() => copyText(statusData.license_public_key_fingerprint, 'License 公钥指纹')}
                  >
                    复制完整指纹
                  </Button>
                </Flex>
              )}

              {/* Release status box */}
              {latest?.update_available ? (
                <div className={`oh-release-highlight${isEE ? ' ee' : ''}`}>
                  <Flex vertical gap={8}>
                    <Flex justify="space-between" align="center" wrap="wrap" gap={8}>
                      <Flex align="center" gap={8} wrap="wrap">
                        <StatusPill tone={isEE ? 'ee' : 'brand'} label={`发现新版本 ${latest.latest_version}`} />
                        {latest.requires_db_migration && <StatusPill tone="warn" label="含数据库结构迁移" />}
                        {latest.signature_verified && <StatusPill tone="ok" dot={false} label="Ed25519 已验签" />}
                      </Flex>
                      <Typography.Text style={{ fontSize: 11.5, color: 'var(--oh-text-muted)' }}>
                        检查于 {formatTime(latest.checked_at)}
                      </Typography.Text>
                    </Flex>
                    {(latest.changelog_zh || latest.changelog_en) && (
                      <Typography.Paragraph
                        ellipsis={{ rows: 2 }}
                        style={{ margin: 0, fontSize: 12.5, color: 'var(--oh-text-secondary)' }}
                      >
                        {latest.changelog_zh || latest.changelog_en}
                      </Typography.Paragraph>
                    )}
                    {canWrite && (
                      <Flex gap={8} wrap="wrap">
                        <Button
                          type="primary"
                          className={isEE ? 'oh-btn-ee' : undefined}
                          icon={<CloudDownloadOutlined />}
                          loading={preflightLoading}
                          disabled={stateMeta.active || activeState === 'ROLLBACK_FAILED_HALTED'}
                          onClick={() => void handleOpenOnlinePreflight()}
                        >
                          查看更新日志与预检升级
                        </Button>
                      </Flex>
                    )}
                  </Flex>
                </div>
              ) : (
                <Flex
                  justify="space-between"
                  align="center"
                  wrap="wrap"
                  gap={8}
                  className="oh-preflight-box"
                >
                  <StatusPill tone="ok" label="当前已是最新稳定版（暂未发现更高版本）" />
                  <Typography.Text style={{ fontSize: 11.5, color: 'var(--oh-text-muted)' }}>
                    {latest?.checked_at ? `最近检查：${formatTime(latest.checked_at)}` : '尚未执行手动检查'}
                  </Typography.Text>
                </Flex>
              )}

              {/* Bottom action row: check_updates_enabled toggle + offline package upload */}
              {canWrite ? (
                <Flex justify="space-between" align="center" wrap="wrap" gap={10}>
                  <Flex align="center" gap={8}>
                    <Switch
                      size="small"
                      checked={checkUpdatesEnabled}
                      loading={savingCheckUpdates}
                      onChange={(checked) => void onToggleCheckUpdates(checked)}
                    />
                    <Typography.Text style={{ fontSize: 12.5 }}>
                      自动检查新版本（仅只读检测，绝不静默自升）
                    </Typography.Text>
                  </Flex>
                  <Button
                    size="small"
                    icon={<UploadOutlined />}
                    disabled={stateMeta.active || activeState === 'ROLLBACK_FAILED_HALTED'}
                    onClick={() => setUploadModalOpen(true)}
                  >
                    上传离线升级包
                  </Button>
                </Flex>
              ) : (
                <FieldHint>仅所有者（owner）或具备 system:write 权限的管理员可执行版本检查与控制面升级。</FieldHint>
              )}
            </Flex>
          </Card>
        </Col>

        {/* Right column: Update source & 5-Gate summary */}
        <Col xs={24} lg={11}>
          <Card size="small" title="更新源与五重安全门禁" style={{ height: '100%' }}>
            <Flex vertical gap={12}>
              <div>
                <Typography.Text strong style={{ fontSize: 12.5, display: 'block', marginBottom: 4 }}>
                  {isEE ? '企业官方 / 内网镜像清单 URL（可选覆盖）' : '官方签名源（支持自定义镜像清单 URL）'}
                </Typography.Text>
                <Input
                  className="oh-mono"
                  size="small"
                  disabled={!canWrite}
                  value={customManifestURL}
                  onChange={(e) => setCustomManifestURL(e.target.value)}
                  placeholder={
                    isEE
                      ? '默认读取 OPSHUB_EE_UPDATE_URL 私有源'
                      : '默认 GitHub Releases 官方签名源 (manifest.json)'
                  }
                />
                <div style={{ marginTop: 4 }}>
                  <FieldHint>
                    {isEE
                      ? '支持私有内网 HTTPS 镜像、自定义 CA 证书与 Bearer 鉴权头（通过环境变量注入）。'
                      : '政企无外网环境可直接使用左侧「上传离线升级包」执行离线五重验签升级。'}
                  </FieldHint>
                </div>
              </div>

              <div>
                <Typography.Text strong style={{ fontSize: 12.5, display: 'block', marginBottom: 6 }}>
                  <SafetyCertificateOutlined style={{ marginRight: 6, color: 'var(--oh-step-done)' }} />
                  五重防篡改门禁保护
                </Typography.Text>
                <Flex gap={6} wrap="wrap">
                  <StatusPill tone="ok" dot={false} label="Ed25519 清单验签" />
                  <StatusPill tone="ok" dot={false} label="Edition 严格隔离" />
                  <StatusPill tone="ok" dot={false} label="SHA-256 + 二进制自检" />
                  <StatusPill tone="ok" dot={false} label="版本单调防降级" />
                  {isEE && <StatusPill tone="ee" dot={false} label="生产公钥指纹防冲掉锁" />}
                </Flex>
              </div>
            </Flex>
          </Card>
        </Col>
      </Row>

      {/* Upgrade & Rollback History Table */}
      <Card size="small" title="控制面升级与回滚历史台账">
        <Table
          rowKey="upgrade_id"
          size="small"
          pagination={{ pageSize: 8, hideOnSinglePage: true }}
          locale={{ emptyText: '暂无控制面升级或回滚记录' }}
          dataSource={history}
          columns={[
            {
              title: '开始时间',
              dataIndex: 'started_at',
              width: 165,
              render: (v: string) => <span className="oh-mono oh-tabular">{formatTime(v)}</span>,
            },
            {
              title: '版本变更',
              key: 'ver',
              render: (_, r) => (
                <span className="oh-mono oh-tabular">
                  {r.from_version || '—'} → {r.target_version || '—'}
                </span>
              ),
            },
            {
              title: '渠道',
              dataIndex: 'source',
              width: 96,
              render: (v: string) => (
                <StatusPill tone="neutral" dot={false} label={v === 'offline' ? '离线上传' : '在线更新'} />
              ),
            },
            {
              title: '数据库引擎',
              dataIndex: 'db_driver',
              width: 116,
              render: (v: string) => <span className="oh-mono">{formatDBDriverLabel(v)}</span>,
            },
            {
              title: '终态',
              dataIndex: 'state',
              width: 140,
              render: (st: string) => {
                const m = getUpgradeStateMeta(st)
                return <StatusPill tone={m.tone} label={m.label} />
              },
            },
            {
              title: '耗时',
              dataIndex: 'duration_ms',
              width: 90,
              render: (ms: number) => <span className="oh-mono oh-tabular">{formatDurationMs(ms)}</span>,
            },
            {
              title: '操作',
              key: 'act',
              width: 100,
              render: (_, r) => (
                <Button
                  size="small"
                  type="link"
                  icon={<FileTextOutlined />}
                  disabled={!r.logs || r.logs.length === 0}
                  onClick={() =>
                    setLogDrawerEntry({
                      title: `升级台账诊断日志 (${r.upgrade_id})`,
                      logs: r.logs ?? [],
                    })
                  }
                >
                  诊断日志
                </Button>
              ),
            },
          ]}
        />
      </Card>

      {/* Unified 5-Gate + Pre-Flight Confirmation Drawer */}
      <UpgradeConfirmDrawer
        open={confirmOpen}
        loading={startingUpgrade}
        source={confirmSource}
        currentVersion={statusData?.current_version || '—'}
        currentCommit={statusData?.current_commit}
        edition={edition}
        osArch={osArch}
        manifest={confirmManifest}
        verification={confirmVerification}
        preflight={confirmPreflight}
        onCancel={() => setConfirmOpen(false)}
        onConfirm={handleConfirmStartUpgrade}
      />

      {/* Offline Package Upload Modal */}
      <Modal
        open={uploadModalOpen}
        title="上传离线控制面升级包"
        onCancel={() => setUploadModalOpen(false)}
        onOk={() => void handleUploadOffline()}
        okText="上传并执行五重校验"
        confirmLoading={uploading}
        destroyOnHidden
      >
        <Flex vertical gap={12}>
          <FieldHint>
            离线包与在线更新共用同一五重强校验与 Pre-Flight 预检抽屉，支持完全断网环境安全升级。
          </FieldHint>
          <div>
            <Typography.Text strong style={{ display: 'block', fontSize: 12.5, marginBottom: 4 }}>
              1. 发行压缩包（.tar.gz）*
            </Typography.Text>
            <input
              type="file"
              accept=".tar.gz,.tgz"
              onChange={(e) => setArchiveFile(e.target.files?.[0] ?? null)}
            />
          </div>
          <div>
            <Typography.Text strong style={{ display: 'block', fontSize: 12.5, marginBottom: 4 }}>
              2. 发行清单（manifest.json）*
            </Typography.Text>
            <input
              type="file"
              accept=".json"
              onChange={(e) => setManifestFile(e.target.files?.[0] ?? null)}
            />
          </div>
          <div>
            <Typography.Text strong style={{ display: 'block', fontSize: 12.5, marginBottom: 4 }}>
              3. Ed25519 签名文件（manifest.json.sig）*
            </Typography.Text>
            <input
              type="file"
              accept=".sig,.txt"
              onChange={(e) => setSigFile(e.target.files?.[0] ?? null)}
            />
          </div>
        </Flex>
      </Modal>

      {/* Reset ROLLBACK_FAILED_HALTED Confirmation Modal */}
      <Modal
        open={resetHaltedOpen}
        title="确认已人工修复并解除停机保护态"
        onCancel={() => {
          setResetHaltedOpen(false)
          setResetPhrase('')
          setResetNote('')
        }}
        onOk={() => void handleResetHalted()}
        okText="确认解除停机态"
        okButtonProps={{ danger: true, disabled: resetPhrase.trim() !== RESET_HALTED_CONFIRM_PHRASE }}
        confirmLoading={resetSubmitting}
        destroyOnHidden
      >
        <Flex vertical gap={12}>
          <FieldHint>
            仅在您已按人工恢复命令还原程序与数据库并验证服务健康后执行此操作。此操作将记录审计日志。
          </FieldHint>
          <div>
            <Typography.Text strong style={{ display: 'block', fontSize: 12.5, marginBottom: 4 }}>
              请输入确认词 <span className="oh-mono">{RESET_HALTED_CONFIRM_PHRASE}</span>：
            </Typography.Text>
            <Input
              className="oh-mono"
              value={resetPhrase}
              onChange={(e) => setResetPhrase(e.target.value)}
              placeholder={RESET_HALTED_CONFIRM_PHRASE}
            />
          </div>
          <div>
            <Typography.Text strong style={{ display: 'block', fontSize: 12.5, marginBottom: 4 }}>
              修复备注（可选）
            </Typography.Text>
            <Input.TextArea
              rows={2}
              value={resetNote}
              onChange={(e) => setResetNote(e.target.value)}
              placeholder="例如：已手动恢复 opshub.db.bak 并核验 PRAGMA integrity_check = ok"
            />
          </div>
        </Flex>
      </Modal>

      {/* Diagnostic Log Drawer */}
      <Drawer
        open={logDrawerEntry !== null}
        onClose={() => setLogDrawerEntry(null)}
        width={620}
        styles={{ wrapper: { maxWidth: '100vw' } }}
        title={logDrawerEntry?.title || '升级诊断日志'}
        extra={
          logDrawerEntry && (
            <Button
              size="small"
              icon={<CopyOutlined />}
              onClick={() => copyText(logDrawerEntry.logs.join('\n'), '诊断日志')}
            >
              复制全部
            </Button>
          )
        }
      >
        <pre
          className="oh-code-surface"
          style={{ margin: 0, padding: 12, whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}
        >
          {(logDrawerEntry?.logs ?? []).join('\n') || '暂无日志记录'}
        </pre>
      </Drawer>
    </Flex>
  )
}
