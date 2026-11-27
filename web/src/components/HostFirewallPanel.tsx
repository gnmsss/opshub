import { useRequestScope } from '../hooks/useRequestScope'
import { useCallback, useEffect, useState } from 'react'
import {
  App,
  Button,
  Flex,
  Form,
  Input,
  Modal,
  Popconfirm,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Tooltip,
} from 'antd'
import { DeleteOutlined, PlusOutlined, QuestionCircleOutlined, ReloadOutlined } from '@ant-design/icons'

import {
  extractLockoutConfirmDetails,
  wave2Api,
  type FirewallRuleItem,
  type FirewallStatusResponse,
  type LockoutConfirmDetails,
} from '../services/wave2Api'
import DangerConfirmModal from './common/DangerConfirmModal'
import IncidentBanner from './common/IncidentBanner'
import StatusPill from './common/StatusPill'

interface Props {
  serverId: string
  online?: boolean
}

type PendingFirewallAction =
  | { kind: 'toggle'; enabled: boolean }
  | {
      kind: 'add'
      payload: {
        direction?: 'in' | 'out'
        action: 'allow' | 'deny' | 'reject'
        protocol: 'tcp' | 'udp' | 'both' | 'any'
        port_spec: string
        source_cidr?: string
        comment?: string
      }
    }
  | { kind: 'delete'; ruleId: string; ruleSummary: string }

export default function HostFirewallPanel({ serverId, online = true }: Props) {
  const { message } = App.useApp()
  const actions = useRequestScope(serverId)
  const [status, setStatus] = useState<FirewallStatusResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [addOpen, setAddOpen] = useState(false)
  const [form] = Form.useForm()

  // Two-step L2 anti-lockout modal state
  const [lockoutModal, setLockoutModal] = useState<{
    details: LockoutConfirmDetails
    pending: PendingFirewallAction
  } | null>(null)

  const load = useCallback(async () => {
    if (!online) return
    setLoading(true)
    try {
      const data = await wave2Api.getFirewall(serverId)
      setStatus(data)
    } catch {
      // handled globally
    } finally {
      setLoading(false)
    }
  }, [online, serverId])

  useEffect(() => {
    void load()
  }, [load])

  const executeAction = async (
    pending: PendingFirewallAction,
    confirmToken?: string,
    overrideHash?: string,
  ) => {
    const expectedHash = overrideHash || status?.ruleset_hash || undefined
    setBusy(true)
    try {
      let next: FirewallStatusResponse
      if (pending.kind === 'toggle') {
        next = await wave2Api.toggleFirewall(serverId, {
          enabled: pending.enabled,
          ensure_ssh_allowed: pending.enabled ? true : undefined,
          expected_ruleset_hash: expectedHash,
          ...(confirmToken ? { confirm_token: confirmToken } : {}),
        })
        message.success(pending.enabled ? '防火墙已启用' : '防火墙已关闭')
      } else if (pending.kind === 'add') {
        next = await wave2Api.addFirewallRule(serverId, {
          ...pending.payload,
          expected_ruleset_hash: expectedHash,
          ...(confirmToken ? { confirm_token: confirmToken } : {}),
        })
        message.success('防火墙规则已添加')
        setAddOpen(false)
        form.resetFields()
      } else {
        next = await wave2Api.deleteFirewallRule(serverId, pending.ruleId, {
          expected_ruleset_hash: expectedHash,
          ...(confirmToken ? { confirm_token: confirmToken } : {}),
        })
        message.success('防火墙规则已删除')
      }
      setStatus(next)
      setLockoutModal(null)
    } catch (err) {
      const lockout = extractLockoutConfirmDetails(err)
      if (lockout && !confirmToken) {
        setLockoutModal({ details: lockout, pending })
        return
      }
      message.error((err as Error).message || '防火墙操作失败')
      void load()
    } finally {
      setBusy(false)
    }
  }

  const handleToggle = (enabled: boolean) => {
    void executeAction({ kind: 'toggle', enabled })
  }

  const handleAdd = async () => {
    const lease = actions.begin()
    const v = await form.validateFields()
    if (!lease.current()) return
    await executeAction({
      kind: 'add',
      payload: {
        direction: 'in',
        action: v.action,
        protocol: v.protocol,
        port_spec: String(v.port_spec).trim(),
        source_cidr: String(v.source_cidr || '').trim() || undefined,
        comment: String(v.comment || '').trim() || undefined,
      },
    })
  }

  const handleDelete = (r: FirewallRuleItem) => {
    void executeAction({
      kind: 'delete',
      ruleId: r.id,
      ruleSummary: `${r.action.toUpperCase()} ${r.port_spec}/${r.protocol} from ${r.source_cidr || 'any'}`,
    })
  }

  if (!online) {
    return (
      <IncidentBanner
        severity="warning"
        dismissible={false}
        title="该主机当前离线，暂无法读取或变更防火墙规则。"
      />
    )
  }

  const protectedPorts = status?.protected_ports ?? []
  const sshPorts = status?.detected_ssh_ports ?? []
  const panelPorts = status?.detected_panel_ports ?? []

  return (
    <Flex vertical gap={12}>
      <Flex justify="space-between" align="center" wrap="wrap" gap={8}>
        <Flex align="center" gap={10} wrap="wrap">
          <StatusPill
            tone={status?.backend && status.backend !== 'none' ? 'ok' : 'warn'}
            label={`驱动：${(status?.backend ?? 'detecting').toUpperCase()}`}
            mono
          />
          <StatusPill
            tone={status?.enabled ? 'ok' : 'neutral'}
            label={status?.enabled ? '防火墙已启用' : '防火墙未启用'}
          />
          {sshPorts.length > 0 && (
            <StatusPill tone="brand" dot={false} label={`SSH :${sshPorts.join(',')}`} mono />
          )}
          {panelPorts.length > 0 && (
            <StatusPill tone="brand" dot={false} label={`Panel :${panelPorts.join(',')}`} mono />
          )}
          {status?.ruleset_hash && (
            <StatusPill
              tone="neutral"
              dot={false}
              label={`hash:${status.ruleset_hash.slice(0, 8)}`}
              tooltip="每次变更均携带规则集哈希校验，防止并发误覆盖"
              mono
            />
          )}
          {status?.backend && status.backend !== 'none' && (
            <Tooltip
              title={`SSH / 面板防锁死双步保护已激活${protectedPorts.length > 0 ? `（受保护端口：${protectedPorts.join(', ')}）` : ''}：若变更可能阻断当前 SSH 或控制端连接，后端将拦截并返回 409 防锁死确认令牌，须二次核验后方可执行。`}
            >
              <QuestionCircleOutlined
                aria-label="SSH / 面板防锁死保护说明"
                style={{ color: 'var(--oh-text-muted)', cursor: 'help', fontSize: 14 }}
              />
            </Tooltip>
          )}
        </Flex>
        <Space wrap>
          <Switch
            checked={Boolean(status?.enabled)}
            loading={busy}
            disabled={!status || status.backend === 'none'}
            checkedChildren="已开启"
            unCheckedChildren="已关闭"
            onChange={handleToggle}
          />
          <Button size="small" icon={<ReloadOutlined />} loading={loading} onClick={() => void load()}>
            刷新
          </Button>
          <Button
            size="small"
            type="primary"
            icon={<PlusOutlined />}
            disabled={!status || status.backend === 'none'}
            onClick={() => setAddOpen(true)}
          >
            添加规则
          </Button>
        </Space>
      </Flex>

      {status?.backend === 'none' && (
        <IncidentBanner
          severity="info"
          dismissible={false}
          title="当前主机未检测到 ufw、firewalld 或 iptables 防火墙后端。"
        />
      )}

      <Table<FirewallRuleItem>
        rowKey="id"
        size="small"
        loading={loading}
        pagination={{ pageSize: 25, hideOnSinglePage: true }}
        scroll={{ x: 'max-content' }}
        dataSource={status?.rules ?? []}
        locale={{ emptyText: '暂无入站/出站防火墙规则' }}
        columns={[
          {
            title: '方向',
            dataIndex: 'direction',
            width: 74,
            render: (d: string) => <Tag>{d === 'out' ? '出站' : '入站'}</Tag>,
          },
          {
            title: '策略',
            dataIndex: 'action',
            width: 90,
            render: (a: FirewallRuleItem['action']) => (
              <StatusPill
                tone={a === 'allow' ? 'ok' : 'err'}
                dot={false}
                label={a === 'allow' ? '放行' : a === 'reject' ? '拒绝' : '丢弃'}
              />
            ),
          },
          {
            title: '端口 / 范围',
            dataIndex: 'port_spec',
            width: 140,
            render: (p: string, r) => (
              <Space size={6}>
                <span className="oh-mono oh-tabular" style={{ fontWeight: 600 }}>
                  {p || 'any'}
                </span>
                {r.protects_ssh && <StatusPill tone="brand" dot={false} label="保护 SSH" />}
              </Space>
            ),
          },
          {
            title: '协议',
            dataIndex: 'protocol',
            width: 85,
            render: (p: string) => <span className="oh-mono">{p.toUpperCase()}</span>,
          },
          {
            title: '来源 CIDR',
            dataIndex: 'source_cidr',
            width: 155,
            render: (s: string) => <span className="oh-mono">{s || '0.0.0.0/0 (全部)'}</span>,
          },
          {
            title: '备注',
            dataIndex: 'comment',
            render: (c?: string) => c || '—',
          },
          {
            title: '操作',
            key: 'act',
            width: 90,
            render: (_, r) => (
              <Popconfirm
                title={`删除防火墙规则 ${r.port_spec}/${r.protocol}？`}
                description={r.protects_ssh ? '该规则保护 SSH 端口，删除将触发防锁死二次确认。' : undefined}
                onConfirm={() => handleDelete(r)}
              >
                <Button size="small" type="link" danger icon={<DeleteOutlined />} loading={busy}>
                  删除
                </Button>
              </Popconfirm>
            ),
          },
        ]}
      />

      <Modal
        open={addOpen}
        title="添加防火墙规则"
        onCancel={() => setAddOpen(false)}
        onOk={() => void handleAdd()}
        confirmLoading={busy}
        okText="应用规则"
        destroyOnHidden
      >
        <Form
          form={form}
          layout="vertical"
          initialValues={{ action: 'allow', protocol: 'tcp', source_cidr: '0.0.0.0/0' }}
        >
          <Form.Item name="action" label="策略" rules={[{ required: true }]}>
            <Select
              options={[
                { value: 'allow', label: '放行 (ALLOW)' },
                { value: 'deny', label: '丢弃 (DENY)' },
                { value: 'reject', label: '拒绝 (REJECT)' },
              ]}
            />
          </Form.Item>
          <Form.Item
            name="port_spec"
            label="端口或端口范围"
            rules={[{ required: true, message: '请输入端口，如 443 或 8000:8100' }]}
          >
            <Input className="oh-mono" placeholder="443 或 8000:8100" />
          </Form.Item>
          <Form.Item name="protocol" label="协议" rules={[{ required: true }]}>
            <Select
              options={[
                { value: 'tcp', label: 'TCP' },
                { value: 'udp', label: 'UDP' },
                { value: 'both', label: 'TCP + UDP' },
              ]}
            />
          </Form.Item>
          <Form.Item name="source_cidr" label="来源 IP / CIDR">
            <Input className="oh-mono" placeholder="0.0.0.0/0（留空表示全部来源）" />
          </Form.Item>
          <Form.Item name="comment" label="备注">
            <Input placeholder="HTTPS 入站流量" />
          </Form.Item>
        </Form>
      </Modal>

      {/* Two-step L2 Anti-Lockout Confirmation Modal */}
      <DangerConfirmModal
        open={lockoutModal !== null}
        title="高危防锁死警告：可能阻断 SSH 或面板管理端口"
        impact={lockoutModal?.details.warning || '此防火墙变更可能影响当前正在使用的管理端口，导致无法重新连接该主机。'}
        diffSummary={
          lockoutModal
            ? [
                lockoutModal.details.action_summary ? `待执行操作：${lockoutModal.details.action_summary}` : '',
                lockoutModal.details.affected_ports.length > 0
                  ? `受影响受保护端口：${lockoutModal.details.affected_ports.join(', ')}`
                  : '',
                `规则集校验哈希：${lockoutModal.details.ruleset_hash || status?.ruleset_hash || '—'}`,
              ]
                .filter(Boolean)
                .join('\n')
            : undefined
        }
        confirmTarget="CONFIRM"
        okText="我已知晓风险，提交确认令牌"
        onCancel={() => setLockoutModal(null)}
        onConfirm={async () => {
          if (!lockoutModal) return
          await executeAction(
            lockoutModal.pending,
            lockoutModal.details.confirm_token,
            lockoutModal.details.ruleset_hash,
          )
        }}
      />
    </Flex>
  )
}
