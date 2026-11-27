import { useRequestScope } from '../hooks/useRequestScope'
import { useCallback, useEffect, useLayoutEffect, useMemo, useState } from 'react'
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
import {
  BellOutlined,
  CheckOutlined,
  CrownOutlined,
  DeleteOutlined,
  EditOutlined,
  PlusOutlined,
  ReloadOutlined,
  SendOutlined,
} from '@ant-design/icons'
import dayjs from 'dayjs'

import DangerConfirmModal from '../components/common/DangerConfirmModal'
import EEFeaturePreview from '../components/common/EEFeaturePreview'
import PageHeader from '../components/common/PageHeader'
import StatusPill from '../components/common/StatusPill'
import { useHostScope } from '../contexts/HostScopeContext'
import NotificationsPage from './Notifications'
import {
  wave2Api,
  type AlertEventRecord,
  type AlertEventsSummary,
  type AlertMetricType,
  type AlertOperator,
  type AlertRuleRecord,
  type AlertSeverity,
  type NotificationChannelSummary,
} from '../services/wave2Api'

const METRIC_META: Record<AlertMetricType, { label: string; unit: string }> = {
  cpu: { label: 'CPU 使用率', unit: '%' },
  memory: { label: '内存使用率', unit: '%' },
  disk: { label: '磁盘使用率', unit: '%' },
  load: { label: '系统负载 (Load1)', unit: '' },
  host_offline: { label: '主机离线', unit: '次' },
  container_exit: { label: '容器异常退出', unit: '次' },
  backup_failed: { label: '备份任务失败', unit: '次' },
  ssl_expiring: { label: 'SSL 证书即将过期', unit: '天' },
}

const OP_LABEL: Record<AlertOperator, string> = {
  gt: '>',
  gte: '>=',
  lt: '<',
  lte: '<=',
  eq: '=',
}

const SEV_META: Record<AlertSeverity, { label: string; tone: 'err' | 'warn' | 'brand' }> = {
  critical: { label: '严重', tone: 'err' },
  warning: { label: '警告', tone: 'warn' },
  info: { label: '提示', tone: 'brand' },
}

export default function AlertsPage() {
  const { message } = App.useApp()
  const { servers, scopeServerId } = useHostScope()
  const [params, setParams] = useSearchParams()
  const tab = params.get('tab') || 'events'

  const [events, setEvents] = useState<AlertEventRecord[]>([])
  const [summary, setSummary] = useState<AlertEventsSummary>({ active_total: 0, critical: 0, warning: 0, info: 0 })
  const [rules, setRules] = useState<AlertRuleRecord[]>([])
  const [channels, setChannels] = useState<NotificationChannelSummary[]>([])
  const [loading, setLoading] = useState(true)

  const [stateFilter, setStateFilter] = useState<'all' | 'firing' | 'resolved'>('all')
  const [severityFilter, setSeverityFilter] = useState<'all' | AlertSeverity>('all')
  const [query, setQuery] = useState('')
  const [busyId, setBusyId] = useState<string | null>(null)

  // Rule modal
  const [ruleModalOpen, setRuleModalOpen] = useState(false)
  const [editingRule, setEditingRule] = useState<AlertRuleRecord | null>(null)
  const [ruleSaving, setRuleSaving] = useState(false)
  const [ruleForm] = Form.useForm()
  const [deleteTarget, setDeleteTarget] = useState<AlertRuleRecord | null>(null)

  const channelMap = useMemo(() => new Map(channels.map((c) => [c.id, c])), [channels])

  const reads = useRequestScope(scopeServerId)
  useLayoutEffect(() => { setEvents([]); setSummary({ active_total: 0, critical: 0, warning: 0, info: 0 }) }, [scopeServerId])
  const load = useCallback(async () => {
    const lease = reads.begin()
    if (!lease.current()) return
    setLoading(true)
    try {
      const [evRes, ruleRes, chRes] = await Promise.all([
        wave2Api.listAlertEvents({
          state: stateFilter === 'all' ? undefined : stateFilter,
          severity: severityFilter === 'all' ? undefined : severityFilter,
          server_id: scopeServerId !== 'all' ? scopeServerId : undefined,
          limit: 200,
        }),
        wave2Api.listAlertRules(),
        wave2Api.listNotificationChannelSummaries().catch(() => ({ channels: [] })),
      ])
      if (!lease.current()) return
      setEvents(Array.isArray(evRes.events) ? evRes.events : [])
      setSummary(evRes.summary ?? { active_total: 0, critical: 0, warning: 0, info: 0 })
      setRules(Array.isArray(ruleRes.rules) ? ruleRes.rules : [])
      setChannels(Array.isArray(chRes.channels) ? chRes.channels : [])
    } catch {
      // handled globally
    } finally {
      if (lease.current()) setLoading(false)
    }
  }, [stateFilter, severityFilter, scopeServerId, reads])

  useEffect(() => {
    void load()
  }, [load])

  const handleAck = async (ev: AlertEventRecord) => {
    setBusyId(ev.id)
    try {
      await wave2Api.ackAlertEvent(ev.id)
      message.success(`已确认告警：${ev.rule_name}`)
      await load()
    } catch {
      // handled globally
    } finally {
      setBusyId(null)
    }
  }

  const handleToggleRule = async (rule: AlertRuleRecord, enabled: boolean) => {
    setBusyId(rule.id)
    try {
      await wave2Api.toggleAlertRule(rule.id, enabled)
      message.success(enabled ? `已启用规则 ${rule.name}` : `已停用规则 ${rule.name}`)
      await load()
    } catch {
      // handled globally
    } finally {
      setBusyId(null)
    }
  }

  const openCreateRule = () => {
    setEditingRule(null)
    ruleForm.resetFields()
    ruleForm.setFieldsValue({
      metric_type: 'cpu',
      operator: 'gte',
      threshold: 85,
      duration_seconds: 180,
      silence_seconds: 1800,
      severity: 'warning',
      notify_on_recovery: true,
      channel_ids: channels.map((c) => c.id),
      server_ids: [],
      enabled: true,
    })
    setRuleModalOpen(true)
  }

  const openEditRule = (r: AlertRuleRecord) => {
    setEditingRule(r)
    ruleForm.resetFields()
    ruleForm.setFieldsValue({
      name: r.name,
      metric_type: r.metric_type,
      operator: r.operator,
      threshold: r.threshold,
      duration_seconds: r.duration_seconds,
      silence_seconds: r.silence_seconds,
      severity: r.severity,
      notify_on_recovery: r.notify_on_recovery,
      channel_ids: r.channel_ids ?? [],
      server_ids: r.scope?.server_ids ?? [],
      enabled: r.enabled,
    })
    setRuleModalOpen(true)
  }

  const submitRule = async () => {
    const v = await ruleForm.validateFields()
    const scope = v.server_ids && v.server_ids.length > 0 ? { server_ids: v.server_ids as string[] } : {}
    setRuleSaving(true)
    try {
      if (editingRule) {
        await wave2Api.updateAlertRule(editingRule.id, {
          name: String(v.name).trim(),
          metric_type: v.metric_type,
          operator: v.operator,
          threshold: Number(v.threshold),
          duration_seconds: Number(v.duration_seconds),
          silence_seconds: Number(v.silence_seconds),
          severity: v.severity,
          notify_on_recovery: Boolean(v.notify_on_recovery),
          channel_ids: (v.channel_ids as string[]) ?? [],
          scope,
          enabled: Boolean(v.enabled),
        })
        message.success(`告警规则 ${v.name} 已更新`)
      } else {
        await wave2Api.createAlertRule({
          name: String(v.name).trim(),
          metric_type: v.metric_type,
          operator: v.operator,
          threshold: Number(v.threshold),
          duration_seconds: Number(v.duration_seconds),
          silence_seconds: Number(v.silence_seconds),
          severity: v.severity,
          notify_on_recovery: Boolean(v.notify_on_recovery),
          channel_ids: (v.channel_ids as string[]) ?? [],
          scope,
          enabled: Boolean(v.enabled),
        })
        message.success(`告警规则 ${v.name} 已创建`)
      }
      setRuleModalOpen(false)
      await load()
    } catch {
      // handled globally
    } finally {
      setRuleSaving(false)
    }
  }

  const visibleEvents = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return events
    return events.filter(
      (e) =>
        e.rule_name.toLowerCase().includes(q) ||
        (e.server_name || '').toLowerCase().includes(q) ||
        (e.target_ref || '').toLowerCase().includes(q) ||
        (e.message || '').toLowerCase().includes(q),
    )
  }, [events, query])

  return (
    <Flex vertical gap={14}>
      <PageHeader
        title="告警与通知中心"
        badge={
          <StatusPill
            tone={
              summary.critical > 0
                ? 'err'
                : summary.active_total > 0
                  ? 'warn'
                  : servers.length === 0
                    ? 'neutral'
                    : 'ok'
            }
            label={
              summary.active_total > 0
                ? `${summary.active_total} 条告警触发中`
                : servers.length === 0
                  ? '暂无监控目标'
                  : '全部健康无告警'
            }
          />
        }
        subtitle="自动化告警评估引擎（8 条内置主机/容器/备份/SSL 规则）、静默抑制、恢复通知与 7 渠道联动"
        extra={
          <Space wrap>
            <Button icon={<ReloadOutlined />} loading={loading} onClick={() => void load()} />
            <Button icon={<SendOutlined />} onClick={() => setParams({ tab: 'channels' }, { replace: true })}>
              通知渠道 ({channels.length})
            </Button>
            <Button type="primary" icon={<PlusOutlined />} onClick={openCreateRule}>
              新建告警规则
            </Button>
          </Space>
        }
      />

      <Row gutter={[12, 12]}>
        <Col xs={12} md={6}>
          <Card size="small">
            <Statistic
              className="oh-tabular"
              title="活跃触发中"
              value={summary.active_total}
              prefix={<BellOutlined />}
            />
          </Card>
        </Col>
        <Col xs={12} md={6}>
          <Card size="small">
            <Statistic
              className="oh-tabular"
              title="严重 (Critical)"
              value={summary.critical}
              styles={{ content: { color: summary.critical > 0 ? 'var(--oh-err)' : undefined } }}
            />
          </Card>
        </Col>
        <Col xs={12} md={6}>
          <Card size="small">
            <Statistic
              className="oh-tabular"
              title="警告 (Warning)"
              value={summary.warning}
              styles={{ content: { color: summary.warning > 0 ? 'var(--oh-warn)' : undefined } }}
            />
          </Card>
        </Col>
        <Col xs={12} md={6}>
          <Card size="small">
            <Statistic
              className="oh-tabular"
              title="启用规则 / 总规则"
              value={`${rules.filter((r) => r.enabled).length} / ${rules.length}`}
            />
          </Card>
        </Col>
      </Row>

      <Card size="small" styles={{ body: { paddingTop: 4 } }}>
        <Tabs
          activeKey={tab}
          onChange={(k) => setParams({ tab: k }, { replace: true })}
          items={[
            {
              key: 'events',
              label: `告警事件 (${visibleEvents.length})`,
              children: (
                <Flex vertical gap={12}>
                  <Flex justify="space-between" align="center" wrap="wrap" gap={8}>
                    <Flex gap={8} wrap="wrap">
                      <Segmented
                        size="small"
                        value={stateFilter}
                        onChange={(v) => setStateFilter(v as typeof stateFilter)}
                        options={[
                          { value: 'all', label: '全部状态' },
                          { value: 'firing', label: '触发中' },
                          { value: 'resolved', label: '已恢复' },
                        ]}
                      />
                      <Segmented
                        size="small"
                        value={severityFilter}
                        onChange={(v) => setSeverityFilter(v as typeof severityFilter)}
                        options={[
                          { value: 'all', label: '全部级别' },
                          { value: 'critical', label: '严重' },
                          { value: 'warning', label: '警告' },
                          { value: 'info', label: '提示' },
                        ]}
                      />
                    </Flex>
                    <Input.Search
                      allowClear
                      size="small"
                      placeholder="搜索规则 / 主机 / 详情"
                      style={{ width: 220 }}
                      value={query}
                      onChange={(e) => setQuery(e.target.value)}
                    />
                  </Flex>

                  <Table<AlertEventRecord>
                    rowKey="id"
                    size="small"
                    loading={loading}
                    pagination={{ pageSize: 25, hideOnSinglePage: true }}
                    scroll={{ x: 'max-content' }}
                    dataSource={visibleEvents}
                    locale={{ emptyText: '当前筛选条件下无告警事件' }}
                    columns={[
                      {
                        title: '级别 / 状态',
                        key: 'sev',
                        width: 155,
                        render: (_, e) => (
                          <Space size={4}>
                            <StatusPill tone={SEV_META[e.severity]?.tone ?? 'neutral'} dot={false} label={SEV_META[e.severity]?.label ?? e.severity} />
                            <StatusPill
                              tone={e.state === 'firing' ? 'err' : 'ok'}
                              label={e.state === 'firing' ? '触发中' : '已恢复'}
                            />
                          </Space>
                        ),
                      },
                      {
                        title: '规则与告警详情',
                        key: 'rule',
                        render: (_, e) => (
                          <Flex vertical gap={2}>
                            <strong>{e.rule_name}</strong>
                            <span style={{ fontSize: 12, color: 'var(--oh-text-secondary)' }}>
                              {e.message || `${e.target_ref || e.server_name}: ${e.current_value} / ${e.threshold_value}`}
                            </span>
                          </Flex>
                        ),
                      },
                      {
                        title: '主机 / 目标',
                        key: 'srv',
                        width: 175,
                        render: (_, e) => (
                          <Flex vertical gap={1}>
                            <span>{e.server_name || e.server_id || '—'}</span>
                            {e.target_ref && (
                              <span className="oh-mono" style={{ fontSize: 11, color: 'var(--oh-text-muted)' }}>
                                {e.target_ref}
                              </span>
                            )}
                          </Flex>
                        ),
                      },
                      {
                        title: '触发 / 恢复时间',
                        key: 'time',
                        width: 155,
                        render: (_, e) => (
                          <Flex vertical gap={1} className="oh-mono oh-tabular" style={{ fontSize: 11.5 }}>
                            <span>{e.fired_at ? dayjs.unix(e.fired_at).format('MM-DD HH:mm:ss') : '—'}</span>
                            {e.resolved_at > 0 && (
                              <span style={{ color: 'var(--oh-ok)' }}>
                                恢复 {dayjs.unix(e.resolved_at).format('MM-DD HH:mm:ss')}
                              </span>
                            )}
                          </Flex>
                        ),
                      },
                      {
                        title: '通知送达',
                        dataIndex: 'delivery_status',
                        width: 120,
                        render: (st: string, e) => (
                          <StatusPill
                            tone={st === 'sent' ? 'ok' : st === 'failed' ? 'err' : 'neutral'}
                            dot={false}
                            label={st === 'sent' ? '已送达' : st === 'failed' ? '送达失败' : '未绑渠道'}
                            tooltip={e.delivery_error || undefined}
                          />
                        ),
                      },
                      {
                        title: '操作',
                        key: 'act',
                        width: 95,
                        render: (_, e) =>
                          e.state === 'firing' ? (
                            <Button
                              size="small"
                              type="link"
                              icon={<CheckOutlined />}
                              loading={busyId === e.id}
                              onClick={() => void handleAck(e)}
                            >
                              确认
                            </Button>
                          ) : (
                            <Typography.Text type="secondary" style={{ fontSize: 12 }}>—</Typography.Text>
                          ),
                      },
                    ]}
                  />
                </Flex>
              ),
            },
            {
              key: 'rules',
              label: `告警规则 (${rules.length})`,
              children: (
                <Table<AlertRuleRecord>
                  rowKey="id"
                  size="small"
                  loading={loading}
                  pagination={false}
                  scroll={{ x: 'max-content' }}
                  dataSource={rules}
                  locale={{ emptyText: '暂无告警规则' }}
                  columns={[
                    {
                      title: '规则名称',
                      key: 'name',
                      render: (_, r) => (
                        <Flex align="center" gap={6} wrap="wrap">
                          <strong>{r.name}</strong>
                          {r.builtin && <Tag color="blue" style={{ marginInlineEnd: 0 }}>内置</Tag>}
                        </Flex>
                      ),
                    },
                    {
                      title: '指标与阈值',
                      key: 'cond',
                      width: 210,
                      render: (_, r) => {
                        const meta = METRIC_META[r.metric_type]
                        return (
                          <span className="oh-mono oh-tabular" style={{ fontSize: 12 }}>
                            {meta?.label ?? r.metric_type} {OP_LABEL[r.operator] ?? r.operator} {r.threshold}{meta?.unit ?? ''}
                          </span>
                        )
                      },
                    },
                    {
                      title: '级别',
                      dataIndex: 'severity',
                      width: 85,
                      render: (s: AlertSeverity) => (
                        <StatusPill tone={SEV_META[s]?.tone ?? 'neutral'} dot={false} label={SEV_META[s]?.label ?? s} />
                      ),
                    },
                    {
                      title: '持续 / 静默',
                      key: 'dur',
                      width: 140,
                      render: (_, r) => (
                        <span className="oh-mono oh-tabular" style={{ fontSize: 12 }}>
                          {r.duration_seconds}s / {Math.round(r.silence_seconds / 60)}m
                        </span>
                      ),
                    },
                    {
                      title: '绑定通知渠道',
                      key: 'ch',
                      render: (_, r) =>
                        r.channel_ids && r.channel_ids.length > 0 ? (
                          <Flex gap={4} wrap="wrap">
                            {r.channel_ids.map((cid) => (
                              <Tag key={cid} style={{ marginInlineEnd: 0 }}>
                                {channelMap.get(cid)?.name ?? cid.slice(0, 8)}
                              </Tag>
                            ))}
                          </Flex>
                        ) : (
                          <Typography.Text type="secondary" style={{ fontSize: 12 }}>未绑定（仅面板展示）</Typography.Text>
                        ),
                    },
                    {
                      title: '启用',
                      dataIndex: 'enabled',
                      width: 75,
                      render: (on: boolean, r) => (
                        <Switch
                          size="small"
                          checked={on}
                          loading={busyId === r.id}
                          onChange={(v) => void handleToggleRule(r, v)}
                        />
                      ),
                    },
                    {
                      title: '操作',
                      key: 'act',
                      width: 115,
                      render: (_, r) => (
                        <Space size={2}>
                          <Tooltip title="编辑规则">
                            <Button size="small" type="text" icon={<EditOutlined />} onClick={() => openEditRule(r)} />
                          </Tooltip>
                          <Tooltip title={r.builtin ? '内置规则不可删除，可停用' : '删除规则'}>
                            <Button
                              size="small"
                              type="text"
                              danger
                              disabled={r.builtin}
                              icon={<DeleteOutlined />}
                              onClick={() => setDeleteTarget(r)}
                            />
                          </Tooltip>
                        </Space>
                      ),
                    },
                  ]}
                />
              ),
            },
            {
              key: 'channels',
              label: `通知渠道 (${channels.length})`,
              children: <NotificationsPage embedded onChannelsChange={() => void load()} />,
            },
            {
              key: 'oncall',
              label: (
                <Space size={6}>
                  <CrownOutlined style={{ color: 'var(--oh-ee)' }} />
                  <span>On-Call 排班升级与 SLA</span>
                </Space>
              ),
              children: (
                <EEFeaturePreview
                  title="EE On-Call 轮值排班、多级升级策略与 MTTA/MTTR SLA"
                  subtitle="按日/周自动轮值排班与临时替班，超时未认领告警按梯度自动升级并实时统计 MTTA / MTTR 与 SLA 达标率。"
                  cards={[
                    { title: '轮值排班与当前值班人', description: '支持每日/每周交接班与临时覆盖，一键查询当前值班响应人。' },
                    { title: '多级超时自动升级', description: '一级超时未确认自动升级至二级/主管并触发多渠道通知。' },
                    { title: 'MTTA / MTTR SLA 度量', description: '精准记录事件确认耗时与修复耗时，自动识别 SLA 违约事件。' },
                  ]}
                />
              ),
            },
          ]}
        />
      </Card>

      {/* Create / Edit Rule Modal */}
      <Modal
        open={ruleModalOpen}
        title={editingRule ? `编辑告警规则 · ${editingRule.name}` : '新建告警规则'}
        onCancel={() => setRuleModalOpen(false)}
        onOk={() => void submitRule()}
        confirmLoading={ruleSaving}
        okText="保存规则"
        width={640}
        destroyOnHidden
      >
        <Form form={ruleForm} layout="vertical">
          <Form.Item name="name" label="规则名称" rules={[{ required: true, message: '请输入规则名称' }]}>
            <Input placeholder="生产主机 CPU 持续高负载" />
          </Form.Item>
          <Row gutter={12}>
            <Col span={10}>
              <Form.Item name="metric_type" label="监控指标" rules={[{ required: true }]}>
                <Select
                  options={Object.entries(METRIC_META).map(([k, v]) => ({
                    value: k,
                    label: v.label,
                  }))}
                />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item name="operator" label="比较符" rules={[{ required: true }]}>
                <Select
                  options={[
                    { value: 'gt', label: '>' },
                    { value: 'gte', label: '>=' },
                    { value: 'lt', label: '<' },
                    { value: 'lte', label: '<=' },
                    { value: 'eq', label: '=' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="threshold" label="触发阈值" rules={[{ required: true }]}>
                <InputNumber style={{ width: '100%' }} />
              </Form.Item>
            </Col>
          </Row>

          <Row gutter={12}>
            <Col span={8}>
              <Form.Item name="severity" label="严重级别" rules={[{ required: true }]}>
                <Select
                  options={[
                    { value: 'critical', label: '严重 (Critical)' },
                    { value: 'warning', label: '警告 (Warning)' },
                    { value: 'info', label: '提示 (Info)' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="duration_seconds" label="持续时间 (秒)" rules={[{ required: true }]}>
                <InputNumber min={0} max={86400} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="silence_seconds" label="静默间隔 (秒)" rules={[{ required: true }]}>
                <InputNumber min={60} max={604800} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
          </Row>

          <Form.Item name="channel_ids" label="通知渠道（多选，留空则仅在告警中心展示）">
            <Select
              mode="multiple"
              allowClear
              placeholder="选择通知渠道"
              options={channels.map((c) => ({
                value: c.id,
                label: `${c.name} (${c.provider})`,
              }))}
            />
          </Form.Item>

          <Form.Item name="server_ids" label="作用主机范围（留空表示全部纳管主机）">
            <Select
              mode="multiple"
              allowClear
              placeholder="全部主机"
              options={servers.map((s) => ({
                value: s.id,
                label: s.name,
              }))}
            />
          </Form.Item>

          <Flex gap={24}>
            <Form.Item name="notify_on_recovery" label="故障恢复时发送恢复通知" valuePropName="checked" style={{ marginBottom: 0 }}>
              <Switch />
            </Form.Item>
            <Form.Item name="enabled" label="启用规则" valuePropName="checked" style={{ marginBottom: 0 }}>
              <Switch />
            </Form.Item>
          </Flex>
        </Form>
      </Modal>

      <DangerConfirmModal
        open={deleteTarget !== null}
        title={`删除告警规则 ${deleteTarget?.name ?? ''}？`}
        impact="删除后将停止该规则的指标评估，历史告警事件保留供审计查看。"
        okText="确认删除"
        onCancel={() => setDeleteTarget(null)}
        onConfirm={async () => {
          if (!deleteTarget) return
          await wave2Api.deleteAlertRule(deleteTarget.id)
          message.success(`已删除规则 ${deleteTarget.name}`)
          setDeleteTarget(null)
          await load()
        }}
      />
    </Flex>
  )
}
