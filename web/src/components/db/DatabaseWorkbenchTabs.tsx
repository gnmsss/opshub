import { useCallback, useEffect, useState } from 'react'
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
  Select,
  Space,
  Table,
  Typography,
} from 'antd'
import {
  AlignLeftOutlined,
  DeleteOutlined,
  DownloadOutlined,
  PlayCircleOutlined,
  PlusOutlined,
  ReloadOutlined,
  SearchOutlined,
} from '@ant-design/icons'

import { formatBytes, formatUptime, type DBDatabase, type DBInstance } from '../../api'
import { useCapabilities } from '../../contexts/CapabilitiesContext'
import {
  wave5Api,
  type ColumnInfo,
  type DBInstanceMetrics,
  type RedisKeyDetail,
  type RedisKeyEntry,
  type SlowLogEntry,
  type SQLQueryResult,
  type TableInfo,
} from '../../services/wave5Api'
import CodeMirrorField from '../common/CodeMirrorField'
import EEFeaturePreview from '../common/EEFeaturePreview'
import FieldHint from '../common/FieldHint'
import StatusPill, { type StatusTone } from '../common/StatusPill'

function formatSqlQuick(raw: string): string {
  const trimmed = raw.trim()
  if (!trimmed) return raw
  return trimmed
    .replace(/\s+/g, ' ')
    .replace(/\b(SELECT|FROM|WHERE|INNER JOIN|LEFT JOIN|RIGHT JOIN|JOIN|GROUP BY|ORDER BY|HAVING|LIMIT|UNION ALL|UNION|VALUES|SET)\b/gi, (m) => `\n${m.toUpperCase()}`)
    .replace(/^\n+/, '')
    .trim()
}

function redisTypeTone(type: string): StatusTone {
  switch (type.toLowerCase()) {
    case 'string':
      return 'brand'
    case 'hash':
      return 'ee'
    case 'list':
      return 'ok'
    case 'set':
      return 'warn'
    case 'zset':
      return 'err'
    default:
      return 'neutral'
  }
}

export function SQLConsoleTab({ inst, dbs }: { inst: DBInstance; dbs: DBDatabase[] }) {
  const { message } = App.useApp()
  const { capabilities } = useCapabilities()
  const isViewer = capabilities.actor?.role === 'viewer'
  const [selectedDb, setSelectedDb] = useState<string>(dbs.find((d) => !d.system)?.name ?? dbs[0]?.name ?? '')
  const [tables, setTables] = useState<TableInfo[]>([])
  const [selectedTable, setSelectedTable] = useState<string>('')
  const [columns, setColumns] = useState<ColumnInfo[]>([])
  const [sql, setSql] = useState('SELECT 1 AS ok;')
  const [running, setRunning] = useState(false)
  const [result, setResult] = useState<SQLQueryResult | null>(null)

  useEffect(() => {
    if (!selectedDb && dbs.length > 0) {
      setSelectedDb(dbs.find((d) => !d.system)?.name ?? dbs[0].name)
    }
  }, [dbs, selectedDb])

  const loadTables = useCallback(async () => {
    if (!selectedDb) return
    try {
      const list = await wave5Api.listDBTables(inst.id, selectedDb)
      setTables(list)
      setSelectedTable('')
      setColumns([])
    } catch {
      setTables([])
    }
  }, [inst.id, selectedDb])

  useEffect(() => {
    void loadTables()
  }, [loadTables])

  const inspectTable = async (name: string) => {
    setSelectedTable(name)
    setSql(`SELECT * FROM ${name} LIMIT 50;`)
    try {
      setColumns(await wave5Api.listDBTableColumns(inst.id, selectedDb, name))
    } catch {
      setColumns([])
    }
  }

  const runQuery = async () => {
    if (!sql.trim()) return
    setRunning(true)
    try {
      setResult(await wave5Api.querySQL(inst.id, selectedDb, sql))
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setRunning(false)
    }
  }

  const exportCsv = async () => {
    try {
      const blob = await wave5Api.exportSQLCSV(inst.id, selectedDb, sql)
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `${inst.name}-${selectedDb || 'query'}.csv`
      a.click()
      URL.revokeObjectURL(url)
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  return (
    <Row gutter={12}>
      <Col xs={24} md={7}>
        <Flex vertical gap={8}>
          <Select
            size="small"
            value={selectedDb}
            onChange={setSelectedDb}
            placeholder="选择数据库"
            options={dbs.map((d) => ({ value: d.name, label: d.name }))}
          />
          <Card size="small" title={`数据表 (${tables.length})`} styles={{ body: { padding: 6, maxHeight: 240, overflow: 'auto' } }}>
            {tables.length === 0 ? (
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>暂无数据表</Typography.Text>
            ) : (
              <Flex vertical gap={2}>
                {tables.map((t) => (
                  <Button
                    key={t.name}
                    size="small"
                    type={selectedTable === t.name ? 'primary' : 'text'}
                    style={{ justifyContent: 'space-between', display: 'flex' }}
                    onClick={() => void inspectTable(t.name)}
                  >
                    <span className="oh-mono" style={{ fontSize: 12 }}>{t.name}</span>
                    <span className="oh-tabular" style={{ fontSize: 11, opacity: 0.75 }}>{t.rows < 0 ? '—' : t.rows}</span>
                  </Button>
                ))}
              </Flex>
            )}
          </Card>
          {selectedTable && (
            <Card size="small" title={`字段 · ${selectedTable}`} styles={{ body: { padding: 6, maxHeight: 190, overflow: 'auto' } }}>
              <Flex vertical gap={4}>
                {columns.map((c) => (
                  <Flex key={c.name} justify="space-between" style={{ fontSize: 11.5 }}>
                    <span className="oh-mono">{c.name}</span>
                    <span className="oh-mono" style={{ color: 'var(--oh-text-muted)' }}>{c.type}</span>
                  </Flex>
                ))}
              </Flex>
            </Card>
          )}
        </Flex>
      </Col>
      <Col xs={24} md={17}>
        <Flex vertical gap={10}>
          <Flex align="center" justify="space-between" wrap gap={8}>
            <Space wrap>
              <StatusPill tone="brand" dot={false} label="LIMIT 500 自动保护" />
              {isViewer && <StatusPill tone="warn" label="只读角色：仅允许 SELECT / SHOW / EXPLAIN" />}
            </Space>
            <Space>
              <Button
                size="small"
                icon={<AlignLeftOutlined />}
                disabled={!sql.trim()}
                onClick={() => setSql((prev) => formatSqlQuick(prev))}
              >
                格式化 SQL
              </Button>
              <Button size="small" icon={<DownloadOutlined />} disabled={!sql.trim()} onClick={() => void exportCsv()}>
                导出 CSV
              </Button>
              <Button size="small" type="primary" icon={<PlayCircleOutlined />} loading={running} onClick={() => void runQuery()}>
                执行查询 (⌘Enter)
              </Button>
            </Space>
          </Flex>
          <div
            onKeyDown={(e) => {
              if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                e.preventDefault()
                void runQuery()
              }
            }}
          >
            <CodeMirrorField value={sql} onChange={setSql} language="sql" height={180} placeholder="输入 SQL 查询语句（⌘/Ctrl + Enter 快速执行）..." />
          </div>
          {result && (
            <Flex vertical gap={6}>
              <Flex gap={8} align="center" wrap>
                <StatusPill tone="ok" label={`${result.row_count} 行 · ${result.duration_ms} ms`} mono />
                {result.truncated && <StatusPill tone="warn" dot={false} label="已触发 500 行安全截断" />}
              </Flex>
              <Table
                size="small"
                scroll={{ x: 'max-content', y: 260 }}
                pagination={{ pageSize: 50, hideOnSinglePage: true }}
                rowKey={(_, idx) => String(idx)}
                dataSource={result.rows.map((r, i) => {
                  const obj: Record<string, string> = { _idx: String(i) }
                  result.columns.forEach((col, ci) => {
                    obj[col] = r[ci] ?? ''
                  })
                  return obj
                })}
                columns={result.columns.map((col) => ({
                  title: <span className="oh-mono">{col}</span>,
                  dataIndex: col,
                  ellipsis: true,
                  render: (val: string) => <span className="oh-mono oh-tabular" style={{ fontSize: 12 }}>{val}</span>,
                }))}
              />
            </Flex>
          )}
        </Flex>
      </Col>
    </Row>
  )
}

export function RedisBrowserTab({ inst }: { inst: DBInstance }) {
  const { message } = App.useApp()
  const [dbIdx, setDbIdx] = useState(0)
  const [pattern, setPattern] = useState('*')
  const [cursor, setCursor] = useState('0')
  const [nextCursor, setNextCursor] = useState('0')
  const [keys, setKeys] = useState<RedisKeyEntry[]>([])
  const [loading, setLoading] = useState(false)
  const [selected, setSelected] = useState<RedisKeyDetail | null>(null)
  const [editVal, setEditVal] = useState('')
  const [editTTL, setEditTTL] = useState<number>(-1)
  const [addOpen, setAddOpen] = useState(false)
  const [addForm] = Form.useForm()

  const scan = useCallback(
    async (cur = '0') => {
      setLoading(true)
      try {
        const res = await wave5Api.redisScanKeys(inst.id, { db: dbIdx, cursor: cur, pattern: pattern || '*', count: 50 })
        setKeys(res.keys ?? [])
        setCursor(cur)
        setNextCursor(res.next_cursor || '0')
      } catch (e) {
        message.error((e as Error).message)
      } finally {
        setLoading(false)
      }
    },
    [inst.id, dbIdx, pattern, message],
  )

  useEffect(() => {
    void scan('0')
  }, [scan])

  const openKey = async (k: RedisKeyEntry) => {
    try {
      const detail = await wave5Api.redisGetKey(inst.id, dbIdx, k.key)
      setSelected(detail)
      setEditVal(typeof detail.value === 'string' ? detail.value : JSON.stringify(detail.value, null, 2))
      setEditTTL(detail.ttl)
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const saveSelected = async () => {
    if (!selected) return
    try {
      if (selected.type === 'string') {
        await wave5Api.redisSetKey(inst.id, { db: dbIdx, key: selected.key, type: 'string', value: editVal, ttl: editTTL })
      } else {
        await wave5Api.redisSetKey(inst.id, { db: dbIdx, key: selected.key, type: selected.type as 'string', ttl: editTTL, ttl_only: true })
      }
      message.success('已保存 Key')
      void scan(cursor)
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const createKey = async () => {
    const v = await addForm.validateFields()
    try {
      await wave5Api.redisSetKey(inst.id, {
        db: dbIdx,
        key: v.key,
        type: 'string',
        value: v.value ?? '',
        ttl: v.ttl ?? -1,
      })
      message.success('已写入 Key')
      setAddOpen(false)
      addForm.resetFields()
      void scan('0')
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  return (
    <Flex vertical gap={12}>
      <Flex gap={8} wrap align="center">
        <Select
          size="small"
          style={{ width: 96 }}
          value={dbIdx}
          onChange={setDbIdx}
          options={Array.from({ length: 16 }, (_, i) => ({ value: i, label: `db${i}` }))}
        />
        <Input
          size="small"
          style={{ width: 220 }}
          className="oh-mono"
          value={pattern}
          onChange={(e) => setPattern(e.target.value)}
          onPressEnter={() => void scan('0')}
          prefix={<SearchOutlined />}
          placeholder="匹配模式，如 session:*"
        />
        <Button size="small" onClick={() => void scan('0')} loading={loading}>扫描</Button>
        <Button size="small" disabled={nextCursor === '0'} onClick={() => void scan(nextCursor)}>下一页游标</Button>
        <StatusPill tone="ok" dot={false} label="SCAN 游标分页（不阻塞实例）" />
        <div style={{ flex: 1 }} />
        <Button size="small" type="primary" icon={<PlusOutlined />} onClick={() => setAddOpen(true)}>写入 Key</Button>
      </Flex>
      <Row gutter={12}>
        <Col xs={24} md={11}>
          <Table<RedisKeyEntry>
            rowKey="key"
            size="small"
            loading={loading}
            dataSource={keys}
            pagination={false}
            scroll={{ y: 340 }}
            onRow={(k) => ({ onClick: () => void openKey(k), style: { cursor: 'pointer' } })}
            columns={[
              { title: 'Key', dataIndex: 'key', ellipsis: true, render: (k: string) => <span className="oh-mono" style={{ fontSize: 12 }}>{k}</span> },
              { title: '类型', dataIndex: 'type', width: 88, render: (t: string) => <StatusPill tone={redisTypeTone(t)} dot={false} label={t.toUpperCase()} mono /> },
              { title: 'TTL', dataIndex: 'ttl', width: 78, render: (t: number) => <span className="oh-tabular">{t < 0 ? '永久' : `${t}s`}</span> },
            ]}
          />
        </Col>
        <Col xs={24} md={13}>
          {selected ? (
            <Card
              size="small"
              title={<span className="oh-mono">{selected.key}</span>}
              extra={
                <Space>
                  <Popconfirm
                    title={`删除 Key ${selected.key}？`}
                    okButtonProps={{ danger: true }}
                    onConfirm={async () => {
                      await wave5Api.redisDeleteKey(inst.id, dbIdx, selected.key)
                      message.success('已删除 Key')
                      setSelected(null)
                      void scan(cursor)
                    }}
                  >
                    <Button size="small" danger icon={<DeleteOutlined />} />
                  </Popconfirm>
                  <Button size="small" type="primary" onClick={() => void saveSelected()}>保存</Button>
                </Space>
              }
            >
              <Flex vertical gap={10}>
                <Flex gap={10} align="center">
                  <StatusPill tone={redisTypeTone(selected.type)} dot={false} label={selected.type.toUpperCase()} mono />
                  <span style={{ fontSize: 12 }}>TTL (秒，-1 永久):</span>
                  <InputNumber size="small" value={editTTL} onChange={(v) => setEditTTL(v ?? -1)} />
                </Flex>
                <Input.TextArea
                  rows={10}
                  className="oh-mono"
                  value={editVal}
                  readOnly={selected.type !== 'string'}
                  onChange={(e) => setEditVal(e.target.value)}
                />
                {selected.type !== 'string' && <FieldHint>非 String 类型支持查看格式化结构与更新 TTL。</FieldHint>}
              </Flex>
            </Card>
          ) : (
            <Card size="small">
              <Typography.Text type="secondary">点击左侧任意 Key 查看值与 TTL</Typography.Text>
            </Card>
          )}
        </Col>
      </Row>
      <Modal open={addOpen} title="写入 Redis String Key" onCancel={() => setAddOpen(false)} onOk={() => void createKey()} destroyOnHidden>
        <Form form={addForm} layout="vertical" initialValues={{ ttl: -1 }}>
          <Form.Item name="key" label="Key" rules={[{ required: true }]}>
            <Input className="oh-mono" />
          </Form.Item>
          <Form.Item name="value" label="Value">
            <Input.TextArea rows={3} className="oh-mono" />
          </Form.Item>
          <Form.Item name="ttl" label="TTL（秒，-1 表示永久）">
            <InputNumber style={{ width: '100%' }} />
          </Form.Item>
        </Form>
      </Modal>
    </Flex>
  )
}

export function DBMetricsAndTuningTab({ inst }: { inst: DBInstance }) {
  const { message } = App.useApp()
  const [metrics, setMetrics] = useState<DBInstanceMetrics | null>(null)
  const [slowLogs, setSlowLogs] = useState<SlowLogEntry[]>([])
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [m, sl] = await Promise.all([
        wave5Api.getDBMetrics(inst.id).catch(() => null),
        wave5Api.getDBSlowLogs(inst.id, 30).catch(() => []),
      ])
      setMetrics(m)
      setSlowLogs(sl)
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [inst.id, message])

  useEffect(() => {
    void load()
  }, [load])

  return (
    <Row gutter={[14, 14]}>
      <Col xs={24} lg={13}>
        <Flex vertical gap={12}>
          <Flex justify="space-between" align="center">
            <Typography.Text strong>实时指标与慢查询日志 (CE)</Typography.Text>
            <Button size="small" icon={<ReloadOutlined />} loading={loading} onClick={() => void load()}>刷新</Button>
          </Flex>
          <Row gutter={[10, 10]}>
            <Col span={8}>
              <div className="oh-kpi-card">
                <div className="oh-kpi-label">当前连接数</div>
                <div className="oh-kpi-value">{metrics?.connections ?? '—'}</div>
              </div>
            </Col>
            <Col span={8}>
              <div className="oh-kpi-card">
                <div className="oh-kpi-label">QPS</div>
                <div className="oh-kpi-value">{metrics ? metrics.qps.toFixed(1) : '—'}</div>
              </div>
            </Col>
            <Col span={8}>
              <div className="oh-kpi-card">
                <div className="oh-kpi-label">内存 / 运行时长</div>
                <div className="oh-kpi-value" style={{ fontSize: 18 }}>
                  {metrics?.memory_human || (metrics?.memory_used_bytes ? formatBytes(metrics.memory_used_bytes) : formatUptime(metrics?.uptime_seconds ?? 0))}
                </div>
              </div>
            </Col>
          </Row>
          <Table<SlowLogEntry>
            rowKey={(r, i) => r.id || String(i)}
            size="small"
            loading={loading}
            dataSource={slowLogs}
            pagination={{ pageSize: 10, hideOnSinglePage: true }}
            locale={{ emptyText: '暂无慢查询记录' }}
            columns={[
              { title: '耗时', dataIndex: 'duration_ms', width: 90, render: (d: number) => <span className="oh-mono oh-tabular">{d.toFixed(1)} ms</span> },
              { title: '库/用户', key: 'du', width: 110, render: (_, r) => <span className="oh-mono" style={{ fontSize: 11.5 }}>{r.database || r.user || '—'}</span> },
              { title: 'SQL / 命令', dataIndex: 'query', ellipsis: true, render: (q: string) => <span className="oh-mono" style={{ fontSize: 11.5 }}>{q}</span> },
            ]}
          />
        </Flex>
      </Col>
      <Col xs={24} lg={11}>
        <EEFeaturePreview
          title="EE 数据库参数调优顾问"
          subtitle="基于目标宿主机内存与 CPU 负载自动生成 InnoDB / PostgreSQL / Redis / MongoDB 调优参数建议与配置片段。"
          cards={[
            { title: '规格自适应', description: '结合宿主机内存容量自动测算 buffer_pool 与 shared_buffers。' },
            { title: '优先级排序', description: '按高/中/低影响分级给出可落地参数值与原理解释。' },
            { title: 'CE 指标永久免费', description: '左侧连接数、QPS 与慢日志排查在社区版中完全开放。' },
          ]}
        />
      </Col>
    </Row>
  )
}
