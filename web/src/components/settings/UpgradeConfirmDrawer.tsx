import { useEffect, useState } from 'react'
import { Button, Checkbox, Collapse, Descriptions, Drawer, Flex, Input, Typography } from 'antd'
import {
  CheckCircleFilled,
  CloseCircleFilled,
  ClusterOutlined,
  SafetyCertificateOutlined,
  WarningFilled,
} from '@ant-design/icons'

import FieldHint from '../common/FieldHint'
import StatusPill from '../common/StatusPill'
import type {
  PreflightResult,
  UpgradeManifest,
  VerificationResult,
} from '../../services/sysupgradeApi'
import {
  canSubmitUpgradeConfirm,
  formatBytesCompact,
  formatVerificationCheckMessage,
  HA_MAINTENANCE_WINDOW_NOTICE,
  PUBKEY_ROTATION_CONFIRM_PHRASE,
  sortVerificationChecks,
} from '../../v21SetupUpgradeLogic.mjs'

interface Props {
  open: boolean
  loading?: boolean
  source: 'online' | 'offline'
  currentVersion: string
  currentCommit?: string
  edition: 'ce' | 'ee' | (string & {})
  osArch: string
  manifest: UpgradeManifest | null
  verification: VerificationResult | null
  preflight: PreflightResult | null
  onCancel: () => void
  onConfirm: (opts: { allowPubkeyRotation: boolean; confirmRotationPhrase: string }) => Promise<void> | void
}

const GATE_LABELS: Record<string, string> = {
  ed25519_signature: '1. Ed25519 manifest.json.sig 签名校验',
  manifest_signature: '1. Ed25519 manifest.json.sig 签名校验',
  edition_match: '2. 版本类型严格一致（CE 仅升 CE / EE 仅升 EE）',
  arch_and_binary_integrity: '3. 目标架构（os/arch）+ SHA-256 + version --json 自报核验',
  version_monotonic: '4. 版本号严格递增且满足 min_from_version 基线',
  license_pubkey_fingerprint: '5. [EE 专属] 生产 License 公钥指纹一致锁',
  ee_license_pubkey_lock: '5. [EE 专属] 生产 License 公钥指纹一致锁',
}

const PREFLIGHT_LABELS: Record<string, string> = {
  disk_space: '磁盘可用空间预检',
  upgrades_dir_writable: '升级快照目录可写性与原子替换检查',
  binary_dir_writable: '控制面程序目录可写性与原子替换检查',
  postgres_backup_tools: 'PostgreSQL pg_dump / pg_restore 兼容性预检',
  sqlite_backup_ready: 'SQLite VACUUM INTO 一致快照能力',
}

function truncateFP(fp?: string): string {
  const s = (fp || '').trim()
  if (s.length <= 18) return s || '—'
  return `${s.slice(0, 10)}…${s.slice(-6)}`
}

export default function UpgradeConfirmDrawer({
  open,
  loading = false,
  source,
  currentVersion,
  currentCommit,
  edition,
  osArch,
  manifest,
  verification,
  preflight,
  onCancel,
  onConfirm,
}: Props) {
  const [allowPubkeyRotation, setAllowPubkeyRotation] = useState(false)
  const [confirmRotationPhrase, setConfirmRotationPhrase] = useState('')

  useEffect(() => {
    if (!open) {
      setAllowPubkeyRotation(false)
      setConfirmRotationPhrase('')
    }
  }, [open])

  const isEE = edition === 'ee'
  const pubkeyRotationRequired = Boolean(verification?.pubkey_rotation_required)
  const canConfirm = canSubmitUpgradeConfirm({
    verification,
    preflight,
    allowPubkeyRotation,
    confirmRotationPhrase,
  })

  const artifact = manifest?.artifacts?.[osArch]
  const changelog = (manifest?.changelog_zh || manifest?.changelog_en || '').trim()

  return (
    <Drawer
      open={open}
      onClose={onCancel}
      width={620}
      styles={{ wrapper: { maxWidth: '100vw' } }}
      destroyOnHidden
      title={
        <Flex align="center" gap={8} wrap="wrap">
          <SafetyCertificateOutlined style={{ color: isEE ? 'var(--oh-ee)' : 'var(--oh-brand)' }} />
          <span>升级前五重强校验与 Pre-Flight 预检</span>
          <StatusPill tone={source === 'offline' ? 'warn' : 'brand'} dot={false} label={source === 'offline' ? '离线上传包' : '在线更新源'} />
        </Flex>
      }
      footer={
        <Flex justify="space-between" align="center" wrap="wrap" gap={8}>
          <FieldHint>
            {canConfirm
              ? '全部门禁与预检已通过，将在停写屏障与一致快照完成后执行升级。'
              : '存在未通过的校验门禁或预检项，已禁用升级按钮。'}
          </FieldHint>
          <Flex gap={8}>
            <Button onClick={onCancel} disabled={loading}>
              取消
            </Button>
            <Button
              type="primary"
              className={isEE ? 'oh-btn-ee' : undefined}
              loading={loading}
              disabled={!canConfirm}
              onClick={() => void onConfirm({ allowPubkeyRotation, confirmRotationPhrase: confirmRotationPhrase.trim() })}
            >
              创建快照并开始升级
            </Button>
          </Flex>
        </Flex>
      }
    >
      <Flex vertical gap={16}>
        {/* 1. Target version delta card */}
        <Descriptions
          size="small"
          bordered
          column={{ xs: 1, sm: 2 }}
          styles={{ label: { whiteSpace: 'nowrap' } }}
          items={[
            {
              key: 'version',
              label: '版本变更',
              children: (
                <span className="oh-mono oh-tabular" style={{ fontWeight: 600 }}>
                  {currentVersion}
                  {currentCommit ? ` (${currentCommit.slice(0, 7)})` : ''} →{' '}
                  {manifest?.version || verification?.target_version || '—'}
                  {manifest?.commit ? ` (${manifest.commit.slice(0, 7)})` : ''}
                </span>
              ),
            },
            {
              key: 'edition_arch',
              label: '版本与目标架构',
              children: (
                <Flex align="center" gap={6} style={{ whiteSpace: 'nowrap' }}>
                  <StatusPill tone={isEE ? 'ee' : 'ok'} dot={false} label={isEE ? '企业版 EE' : '社区版 CE'} />
                  <span className="oh-mono" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>{osArch}</span>
                </Flex>
              ),
            },
            {
              key: 'size',
              label: '安装包体积',
              children: <span className="oh-tabular">{artifact ? formatBytesCompact(artifact.size) : '—'}</span>,
            },
            {
              key: 'db_mig',
              label: '数据库结构迁移',
              children: manifest?.requires_db_migration ? (
                <StatusPill
                  tone="warn"
                  label={
                    manifest.schema_version_target
                      ? `含迁移（目标 Schema v${manifest.schema_version_target}）`
                      : '含数据库结构迁移'
                  }
                />
              ) : (
                <StatusPill tone="ok" dot={false} label="无结构变更" />
              ),
            },
          ]}
        />

        {changelog && (
          <div>
            <Typography.Text strong style={{ display: 'block', fontSize: 12.5, marginBottom: 6 }}>
              更新日志（Changelog）
            </Typography.Text>
            <pre
              style={{
                margin: 0,
                padding: '10px 12px',
                maxHeight: 150,
                overflowY: 'auto',
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-word',
                background: 'var(--oh-preflight-bg)',
                color: 'var(--oh-text-primary)',
                border: '1px solid var(--oh-border)',
                borderRadius: 8,
                fontSize: 12,
                lineHeight: 1.6,
              }}
            >
              {changelog}
            </pre>
          </div>
        )}

        {/* 2. Gate verification checklist (4 gates for CE, 5 gates for EE) */}
        <div>
          <Flex justify="space-between" align="center" style={{ marginBottom: 6 }}>
            <Typography.Text strong style={{ fontSize: 13 }}>
              {isEE ? '五重安全门禁核验清单' : '四重安全门禁核验清单'}
            </Typography.Text>
            <StatusPill
              tone={verification?.passed ? 'ok' : pubkeyRotationRequired ? 'err' : 'warn'}
              label={verification?.passed ? '门禁已通过' : '存在拦截项'}
            />
          </Flex>
          <div className="oh-preflight-box">
            <Flex vertical gap={8}>
              {sortVerificationChecks(verification?.checks, edition).map((chk) => (
                <Flex key={chk.gate} align="flex-start" gap={8} style={{ fontSize: 12.5 }}>
                  {chk.passed ? (
                    <CheckCircleFilled style={{ color: 'var(--oh-step-done)', marginTop: 3, flexShrink: 0 }} />
                  ) : (
                    <CloseCircleFilled style={{ color: 'var(--oh-err)', marginTop: 3, flexShrink: 0 }} />
                  )}
                  <Flex vertical gap={2} style={{ minWidth: 0 }}>
                    <Typography.Text strong style={{ fontSize: 12.5 }}>
                      {GATE_LABELS[chk.gate] || chk.gate}
                    </Typography.Text>
                    <Typography.Text style={{ fontSize: 12, color: chk.passed ? 'var(--oh-text-secondary)' : 'var(--oh-err)' }}>
                      {formatVerificationCheckMessage(chk)}
                    </Typography.Text>
                  </Flex>
                </Flex>
              ))}
            </Flex>
          </div>
        </div>

        {/* EE license public key fingerprint mismatch hard block */}
        {pubkeyRotationRequired && (
          <div className="oh-halt-card" role="alert">
            <Flex vertical gap={10}>
              <Flex align="flex-start" gap={8}>
                <CloseCircleFilled style={{ color: 'var(--oh-err)', fontSize: 16, marginTop: 2, flexShrink: 0 }} />
                <Flex vertical gap={4}>
                  <Typography.Text strong style={{ color: 'var(--oh-err)', fontSize: 13 }}>
                    生产 License 公钥指纹不匹配（409 UPGRADE_PUBKEY_MISMATCH）
                  </Typography.Text>
                  <Typography.Text style={{ fontSize: 12.5, color: 'var(--oh-text-primary)' }}>
                    目标升级包内置的 Ed25519 License 公钥与当前实例不一致，继续升级可能导致现有商业授权全部失效！
                  </Typography.Text>
                  <div className="oh-mono" style={{ fontSize: 11.5, color: 'var(--oh-text-secondary)' }}>
                    <div>当前公钥指纹：{truncateFP(verification?.current_license_pubkey_fingerprint)}</div>
                    <div>新包公钥指纹：{truncateFP(verification?.staged_license_pubkey_fingerprint)}</div>
                  </div>
                </Flex>
              </Flex>

              <Collapse
                size="small"
                items={[
                  {
                    key: 'rotate-key',
                    label: '高危操作：显式授权生产 License 公钥轮换',
                    children: (
                      <Flex vertical gap={10}>
                        <Checkbox
                          checked={allowPubkeyRotation}
                          onChange={(e) => setAllowPubkeyRotation(e.target.checked)}
                        >
                          允许生产 License 公钥轮换（我已备好由新公钥签发的商业 License）
                        </Checkbox>
                        <div>
                          <Typography.Text style={{ fontSize: 12, display: 'block', marginBottom: 4 }}>
                            请输入确认词 <span className="oh-mono" style={{ fontWeight: 700 }}>{PUBKEY_ROTATION_CONFIRM_PHRASE}</span> 以解锁升级：
                          </Typography.Text>
                          <Input
                            className="oh-mono"
                            value={confirmRotationPhrase}
                            onChange={(e) => setConfirmRotationPhrase(e.target.value)}
                            placeholder={PUBKEY_ROTATION_CONFIRM_PHRASE}
                            disabled={!allowPubkeyRotation}
                          />
                        </div>
                      </Flex>
                    ),
                  },
                ]}
              />
            </Flex>
          </div>
        )}

        {/* 3. Pre-Flight environment & snapshot readiness */}
        <div>
          <Flex justify="space-between" align="center" style={{ marginBottom: 6 }}>
            <Typography.Text strong style={{ fontSize: 13 }}>
              Pre-Flight 环境与一致快照预检
            </Typography.Text>
            <StatusPill
              tone={preflight?.passed ? 'ok' : 'err'}
              label={
                preflight
                  ? `可用 ${formatBytesCompact(preflight.available_disk_bytes)} / 需 ${formatBytesCompact(preflight.required_disk_bytes)}`
                  : '未检测'
              }
            />
          </Flex>
          <div className="oh-preflight-box">
            <Flex vertical gap={8}>
              {(preflight?.checks ?? []).map((chk) => (
                <Flex key={chk.name} align="flex-start" gap={8} style={{ fontSize: 12.5 }}>
                  {chk.passed ? (
                    <CheckCircleFilled style={{ color: 'var(--oh-step-done)', marginTop: 3, flexShrink: 0 }} />
                  ) : (
                    <CloseCircleFilled style={{ color: 'var(--oh-err)', marginTop: 3, flexShrink: 0 }} />
                  )}
                  <Flex vertical gap={2} style={{ minWidth: 0 }}>
                    <Typography.Text strong style={{ fontSize: 12.5 }}>
                      {PREFLIGHT_LABELS[chk.name] || chk.name}
                    </Typography.Text>
                    <Typography.Text style={{ fontSize: 12, color: chk.passed ? 'var(--oh-text-secondary)' : 'var(--oh-err)' }}>
                      {chk.message}
                    </Typography.Text>
                  </Flex>
                </Flex>
              ))}
            </Flex>
          </div>
        </div>

        {/* 4. EE PG HA maintenance window amber notice */}
        {preflight?.is_ha_mode && (
          <div className="oh-rollback-card">
            <Flex align="flex-start" gap={8}>
              <ClusterOutlined style={{ color: 'var(--oh-warn)', fontSize: 16, marginTop: 2, flexShrink: 0 }} />
              <Flex vertical gap={4}>
                <Flex align="center" gap={6} wrap="wrap">
                  <Typography.Text strong style={{ fontSize: 12.5, color: 'var(--oh-warn)' }}>
                    EE PostgreSQL HA 集群互斥维护窗口提示
                  </Typography.Text>
                  <StatusPill tone="warn" dot={false} label="全群维护窗口互斥升级" />
                </Flex>
                <Typography.Text style={{ fontSize: 12, color: 'var(--oh-text-primary)' }}>
                  {HA_MAINTENANCE_WINDOW_NOTICE}
                </Typography.Text>
              </Flex>
            </Flex>
          </div>
        )}

        {/* Rollback guarantee footer hint */}
        <Flex align="center" gap={6} style={{ fontSize: 12, color: 'var(--oh-text-muted)' }}>
          <WarningFilled style={{ color: 'var(--oh-brand)' }} />
          <span>升级由独立监督器进程守护，若迁移失败或新版 45 秒健康探活未通过，将自动回滚原程序与数据库快照。</span>
        </Flex>
      </Flex>
    </Drawer>
  )
}
