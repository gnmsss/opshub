import { useRequestScope } from '../hooks/useRequestScope'
import { useCallback, useEffect, useMemo, useState } from 'react'
import { App, Button, Card, Col, Flex, Row, Space, Table, Typography } from 'antd'
import { DeleteOutlined, PlusOutlined, ReloadOutlined } from '@ant-design/icons'

import { dbApi, type DBInstance } from '../api'
import BrandIcon from '../components/common/BrandIcon'
import DangerConfirmModal from '../components/common/DangerConfirmModal'
import EEFeaturePreview from '../components/common/EEFeaturePreview'
import FieldHint from '../components/common/FieldHint'
import PageHeader from '../components/common/PageHeader'
import StatusPill from '../components/common/StatusPill'
import AddInstanceModal, { DB_LABEL } from '../components/db/AddInstanceModal'
import InstanceDrawer from '../components/db/InstanceDrawer'
import { useHostScope } from '../contexts/HostScopeContext'

export default function DatabasesPage() {
  const { scopeServerId } = useHostScope()
  return <ScopedDatabasesPage key={scopeServerId} />
}

function ScopedDatabasesPage() {
  const { message } = App.useApp()
  const { scopeServerId } = useHostScope()
  const [list, setList] = useState<DBInstance[]>([])
  const [loading, setLoading] = useState(true)
  const [adding, setAdding] = useState(false)
  const [open, setOpen] = useState<DBInstance | null>(null)
  const [removing, setRemoving] = useState<DBInstance | null>(null)
  const reads = useRequestScope(scopeServerId)

  const load = useCallback(async () => {
    const lease = reads.begin()
    if (!lease.current()) return
    try {
      const list = await dbApi.instances()
      if (lease.current()) setList(list)
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      if (lease.current()) setLoading(false)
    }
  }, [message, reads])

  useEffect(() => {
    void load()
  }, [load])

  const scopedList = useMemo(
    () => (scopeServerId === 'all' ? list : list.filter((d) => d.server_id === scopeServerId)),
    [list, scopeServerId],
  )

  return (
    <Flex vertical gap={14}>
      <PageHeader
        title="数据库管理"
        badge={
          <StatusPill
            tone="brand"
            label={`${scopedList.length} 个纳管实例`}
            tooltip="自动发现 Docker 容器中的 MySQL / PostgreSQL / Redis，也支持手动纳管宿主机实例。"
          />
        }
        subtitle="MySQL / PostgreSQL / Redis / MongoDB 实例、库表账号权限、慢查询与企业级参数调优"
        extra={
          <Space>
            <Button icon={<ReloadOutlined />} onClick={() => void load()} />
            <Button type="primary" icon={<PlusOutlined />} onClick={() => setAdding(true)}>
              添加数据库
            </Button>
          </Space>
        }
      />

      <Card size="small">
        <Table
          rowKey="id"
          size="small"
          loading={loading}
          dataSource={scopedList}
          pagination={false}
          locale={{ emptyText: '还没有添加数据库，点击右上角「添加数据库」' }}
          onRow={(d) => ({ onClick: () => setOpen(d), style: { cursor: 'pointer' } })}
          columns={[
            {
              title: '名称',
              dataIndex: 'name',
              render: (n: string, d) => (
                <Flex gap={9} align="center">
                  <BrandIcon name={d.type} size={28} />
                  <Typography.Link strong>{n}</Typography.Link>
                  <StatusPill tone={d.online ? 'ok' : 'err'} label={d.online ? '在线' : '离线'} />
                </Flex>
              ),
            },
            {
              title: '类型',
              dataIndex: 'type',
              render: (t: DBInstance['type']) => <StatusPill tone="brand" dot={false} label={DB_LABEL[t]} />,
            },
            { title: '版本', dataIndex: 'version', render: (v: string) => <span className="oh-mono">{v || '—'}</span> },
            { title: '服务器', dataIndex: 'server_name' },
            {
              title: '连接方式',
              key: 'mode',
              render: (_, d) => (
                <span className="oh-mono" style={{ fontSize: 12 }}>
                  {d.mode === 'container' ? `容器 ${d.container}` : `${d.host}:${d.port}`}
                </span>
              ),
            },
            {
              title: '操作',
              key: 'a',
              width: 70,
              render: (_, d) => (
                <span onClick={(e) => e.stopPropagation()}>
                  <Button type="text" size="small" danger icon={<DeleteOutlined />} onClick={() => setRemoving(d)} />
                </span>
              ),
            },
          ]}
        />
      </Card>

      {/* MongoDB (CE Open) & Enterprise Parameter Tuning (EE Guarded) */}
      <Row gutter={[14, 14]}>
        <Col xs={24} lg={12}>
          <Card
            size="small"
            style={{ height: '100%' }}
            title={
              <Flex align="center" gap={8}>
                <BrandIcon name="mongodb" size={24} />
                <span>MongoDB 纳管与慢查询工作台</span>
                <StatusPill tone="ok" dot={false} label="CE 免费开放" />
              </Flex>
            }
          >
            <Flex vertical gap={10}>
              <Typography.Paragraph style={{ margin: 0, fontSize: 12.5, color: 'var(--oh-text-secondary)' }}>
                面向社区版与企业版统一开放 MongoDB 7.x 容器发现与手动纳管（支持 authSource 认证库）、集合统计、慢查询检索与 mongodump / mongorestore 校验备份。
              </Typography.Paragraph>
              <Flex justify="space-between" align="center" style={{ padding: '8px 10px', borderRadius: 8, background: 'var(--oh-bg-subtle)', border: '1px solid var(--oh-border)' }}>
                <span style={{ fontSize: 12.5 }}>SQL 在线查询（LIMIT 500 保护）&amp; Redis SCAN 浏览</span>
                <StatusPill tone="ok" dot={false} label="CE 全含" />
              </Flex>
              <Flex justify="space-between" align="center" style={{ padding: '8px 10px', borderRadius: 8, background: 'var(--oh-bg-subtle)', border: '1px solid var(--oh-border)' }}>
                <span style={{ fontSize: 12.5 }}>MongoDB authSource 纳管与备份恢复</span>
                <Button size="small" onClick={() => setAdding(true)}>
                  接入实例
                </Button>
              </Flex>
              <FieldHint>CE 社区版永久保留数据库日常运维、慢日志排查与备份导出能力，绝不锁死存量实例。</FieldHint>
            </Flex>
          </Card>
        </Col>

        <Col xs={24} lg={12}>
          <EEFeaturePreview
            title="数据库参数调优建议与主从复制监控"
            subtitle="根据宿主机内存自动生成 InnoDB / PostgreSQL 参数调优 Diff，预览确认后一键安全应用并持续监测主从复制延迟。"
            cards={[
              { title: '内存感知参数建议', description: '自动测算缓冲池与最大连接数，生成可视化 Diff 预览后再应用。' },
              { title: '主从复制延迟告警', description: '持续追踪 MySQL / PostgreSQL 副本延迟秒数并联动告警升级。' },
              { title: 'CE MongoDB 免费可用', description: '左侧 MongoDB 纳管、慢日志与备份恢复在 CE 下永久开放不受影响。' },
            ]}
          />
        </Col>
      </Row>

      <AddInstanceModal
        scopeServerId={scopeServerId}
        open={adding}
        onClose={(added) => {
          setAdding(false)
          if (added) void load()
        }}
      />
      {open && <InstanceDrawer inst={open} onClose={() => setOpen(null)} />}

      <DangerConfirmModal
        open={removing !== null}
        title={removing ? `移除数据库纳管：${removing.name}？` : '移除数据库'}
        impact="仅从 OpsHub 控制台移除该实例纳管记录，数据库服务本身及业务数据完全不受影响。"
        confirmTarget={removing?.name}
        okText="确认移除"
        onCancel={() => setRemoving(null)}
        onConfirm={async () => {
          if (!removing) return
          try {
            await dbApi.remove(removing.id)
            message.success(`已移除 ${removing.name}`)
            setRemoving(null)
            void load()
          } catch (e) {
            message.error((e as Error).message)
          }
        }}
      />
    </Flex>
  )
}
