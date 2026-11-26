import { useCallback, useEffect, useState } from 'react'
import {
  App,
  Button,
  Card,
  Descriptions,
  Drawer,
  Flex,
  Space,
  Table,
} from 'antd'
import {
  CloudUploadOutlined,
  CrownOutlined,
  MedicineBoxOutlined,
  ReloadOutlined,
} from '@ant-design/icons'

import type { Server } from '../../api'
import {
  wave5Api,
  type AgentDiagnoseResult,
  type AgentVersionInfo,
} from '../../services/wave5Api'
import DangerConfirmModal from '../common/DangerConfirmModal'
import EEFeaturePreview from '../common/EEFeaturePreview'
import FieldHint from '../common/FieldHint'
import StatusPill from '../common/StatusPill'

export function AgentLifecycleDrawer({
  open,
  servers,
  onClose,
  onRefresh,
}: {
  open: boolean
  servers: Server[]
  onClose: () => void
  onRefresh: () => void
}) {
  const { message } = App.useApp()
  const [versions, setVersions] = useState<AgentVersionInfo[]>([])
  const [targetVersion, setTargetVersion] = useState('')
  const [loading, setLoading] = useState(false)
  const [selectedIds, setSelectedIds] = useState<string[]>([])
  const [diagTarget, setDiagTarget] = useState<{ server: string; result: AgentDiagnoseResult } | null>(null)
  const [uninstallTarget, setUninstallTarget] = useState<Server | null>(null)
  const [busyId, setBusyId] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await wave5Api.listAgentVersions()
      setVersions(res.agents ?? [])
      setTargetVersion(res.target_version || '')
    } catch {
      setVersions([])
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (open) void load()
  }, [open, load])

  const upgradeOne = async (sid: string) => {
    setBusyId(sid)
    try {
      const res = await wave5Api.upgradeAgent(sid)
      message.success(`升级指令已下发：${res.status}（含 30s 健康检查自动回滚保护）`)
      void load()
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setBusyId(null)
    }
  }

  const batchUpgrade = async () => {
    if (selectedIds.length === 0) return
    setBusyId('batch')
    try {
      const res = await wave5Api.batchUpgradeAgents(selectedIds)
      message.success(`批量升级完成：${res.succeeded}/${res.total} 成功`)
      setSelectedIds([])
      void load()
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setBusyId(null)
    }
  }

  return (
    <Drawer
      open={open}
      width={860}
      styles={{ wrapper: { maxWidth: '100vw' } }}
      onClose={onClose}
      title={
        <Space>
          <span>Agent 版本管理、诊断与无损升级</span>
          {targetVersion && <StatusPill tone="brand" dot={false} label={`最新 ${targetVersion}`} mono />}
        </Space>
      }
      extra={
        <Space>
          <Button size="small" icon={<ReloadOutlined />} loading={loading} onClick={() => void load()} />
          <Button
            size="small"
            type="primary"
            icon={<CloudUploadOutlined />}
            disabled={selectedIds.length === 0}
            loading={busyId === 'batch'}
            onClick={() => void batchUpgrade()}
          >
            批量升级已选 ({selectedIds.length})
          </Button>
        </Space>
      }
    >
      <Flex vertical gap={14}>
        <FieldHint>Agent 升级内置 30 秒心跳健康检查，若新版本无法重连主控端，将自动回滚至升级前二进制版本。</FieldHint>
        <Table<AgentVersionInfo>
          rowKey="server_id"
          size="small"
          loading={loading}
          dataSource={versions}
          pagination={false}
          rowSelection={{ selectedRowKeys: selectedIds, onChange: (k) => setSelectedIds(k as string[]) }}
          columns={[
            { title: '主机', dataIndex: 'name', render: (n: string) => <strong>{n}</strong> },
            {
              title: '在线状态',
              dataIndex: 'online',
              width: 90,
              render: (on: boolean) => <StatusPill tone={on ? 'ok' : 'err'} label={on ? '在线' : '离线'} />,
            },
            {
              title: '当前版本 / 目标版本',
              key: 'ver',
              render: (_, v) => (
                <Space size={6}>
                  <span className="oh-mono">{v.current_version || 'unknown'}</span>
                  {v.upgrade_available && <StatusPill tone="warn" dot={false} label={`可升级至 ${v.target_version}`} mono />}
                </Space>
              ),
            },
            { title: '架构', key: 'arch', width: 110, render: (_, v) => <span className="oh-mono">{v.os}/{v.arch}</span> },
            {
              title: '操作',
              key: 'act',
              width: 240,
              render: (_, v) => {
                const srv = servers.find((s) => s.id === v.server_id)
                return (
                  <Space size={4}>
                    <Button
                      size="small"
                      icon={<CloudUploadOutlined />}
                      disabled={!v.online}
                      loading={busyId === v.server_id}
                      onClick={() => void upgradeOne(v.server_id)}
                    >
                      升级
                    </Button>
                    <Button
                      size="small"
                      icon={<MedicineBoxOutlined />}
                      onClick={async () => {
                        const res = await wave5Api.diagnoseAgent(v.server_id)
                        setDiagTarget({ server: v.name, result: res })
                      }}
                    >
                      诊断
                    </Button>
                    {srv && (
                      <Button size="small" danger onClick={() => setUninstallTarget(srv)}>
                        卸载
                      </Button>
                    )}
                  </Space>
                )
              },
            },
          ]}
        />

        {diagTarget && (
          <Card size="small" title={`诊断报告 · ${diagTarget.server}`} extra={<Button size="small" onClick={() => setDiagTarget(null)}>收起</Button>}>
            <Descriptions
              size="small"
              bordered
              column={2}
              items={[
                { key: 'on', label: '连通性', children: <StatusPill tone={diagTarget.result.online ? 'ok' : 'err'} label={diagTarget.result.online ? '在线' : '离线'} /> },
                { key: 'lat', label: '心跳延迟', children: <span className="oh-mono oh-tabular">{diagTarget.result.heartbeat_latency_ms ?? '—'} ms</span> },
                { key: 'mtls', label: 'mTLS 认证', children: <StatusPill tone={diagTarget.result.mtls_enabled ? 'ok' : 'warn'} label={diagTarget.result.mtls_enabled ? '双向证书' : '兼容模式'} /> },
                { key: 'ver', label: 'Agent 版本', children: <span className="oh-mono">{diagTarget.result.current_version}</span> },
                { key: 'exec', label: '指令探针', children: <StatusPill tone={diagTarget.result.exec_probe_ok ? 'ok' : 'err'} label={diagTarget.result.exec_probe_ok ? `通过 (${diagTarget.result.exec_probe_latency_ms}ms)` : diagTarget.result.exec_probe_error || '失败'} /> },
                { key: 'tun', label: '控制隧道', children: <StatusPill tone={diagTarget.result.control_tunnel_attached ? 'ok' : 'warn'} label={diagTarget.result.control_tunnel_attached ? '已挂载' : '未就绪'} /> },
              ]}
            />
          </Card>
        )}
      </Flex>

      <DangerConfirmModal
        open={uninstallTarget !== null}
        title={`安全卸载主机 Agent · ${uninstallTarget?.name ?? ''}`}
        impact="将停止远端 Agent 进程、清理 systemd 单元并从控制台移除纳管记录，不影响宿主机上的业务容器与数据。"
        confirmTarget={uninstallTarget?.name}
        okText="确认卸载 Agent"
        onCancel={() => setUninstallTarget(null)}
        onConfirm={async () => {
          if (!uninstallTarget) return
          await wave5Api.uninstallAgent(uninstallTarget.id, uninstallTarget.name)
          message.success(`已卸载 ${uninstallTarget.name} 的 Agent`)
          setUninstallTarget(null)
          void load()
          onRefresh()
        }}
      />
    </Drawer>
  )
}

export function BatchOrchestrationDrawer({
  open,
  onClose,
}: {
  open: boolean
  servers?: Server[]
  onClose: () => void
}) {
  return (
    <Drawer
      open={open}
      width={980}
      styles={{ wrapper: { maxWidth: '100vw' } }}
      onClose={onClose}
      title={
        <Flex align="center" gap={8} wrap>
          <CrownOutlined style={{ color: 'var(--oh-ee)' }} />
          <span>滚动批量编排与维护窗口 (EE)</span>
        </Flex>
      }
    >
      <EEFeaturePreview
        title="企业级滚动批量编排与变更维护窗口"
        subtitle="支持分批灰度下发脚本命令、异常失败阈值熔断、一键触发回滚脚本，以及与审批流深度联动的变更维护窗口日历。"
        cards={[
          { title: '分批灰度与熔断保护', description: '按批次大小依次在多台主机执行，失败率触发阈值立即熔断停机。' },
          { title: '自动/手动回滚剧本', description: '支持配置配套回滚命令，异常时一键撤销已变更节点。' },
          { title: '维护窗口联动 ChangeGate', description: '高危审批提案可排入维护窗口，自动校验当前是否处于允许变更时段。' },
        ]}
      />
    </Drawer>
  )
}

export function FleetCronTab(_props: { servers?: Server[] }) {
  return (
    <EEFeaturePreview
      title="EE 跨机集群统一作业调度 (Fleet Cron)"
      subtitle="一次编排即可按 Cron 周期跨多台服务器并发执行脚本与巡检任务，统一汇总各节点执行状态与标准输出日志。"
      cards={[
        { title: '多机扇出并发调度', description: '支持按主机多选或分组批量下发定时任务，杜绝逐台维护漂移。' },
        { title: '单次执行全量汇总', description: '聚合展示每台节点的成功/失败状态、退出码与耗时。' },
        { title: '随时手动立即触发', description: '无需等待下一个 Cron 周期，一键触发全集群立即演练。' },
      ]}
    />
  )
}
