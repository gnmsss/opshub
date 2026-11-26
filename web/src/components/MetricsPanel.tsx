import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { Button, Card, Col, Empty, Flex, Progress, Row, Segmented, Spin, Table, Typography } from 'antd'
import { ReloadOutlined } from '@ant-design/icons'
import * as echarts from 'echarts/core'
import { LineChart } from 'echarts/charts'
import { DataZoomComponent, GridComponent, LegendComponent, MarkPointComponent, TooltipComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import dayjs from 'dayjs'

import { api, formatBytes, type MetricPoint, type MetricRange } from '../api'
import { metricValue, networkMetricValue } from '../metricValidity.mjs'
import { wave5Api, type DiskMountPoint } from '../services/wave5Api'
import { getChartPalette } from '../theme/tokens'
import { useOpsHubTheme } from '../theme/ThemeProvider'
import IncidentBanner from './common/IncidentBanner'
import StatusPill from './common/StatusPill'

echarts.use([LineChart, GridComponent, TooltipComponent, LegendComponent, DataZoomComponent, MarkPointComponent, CanvasRenderer])

const CHART_GROUP = 'opshub-host-metrics'

const RANGE_MS: Record<MetricRange, number> = {
  '1h': 3600e3,
  '6h': 6 * 3600e3,
  '24h': 24 * 3600e3,
  '7d': 7 * 24 * 3600e3,
  '30d': 30 * 24 * 3600e3,
}

const RANGES: { label: string; value: MetricRange }[] = [
  { label: '1h', value: '1h' },
  { label: '6h', value: '6h' },
  { label: '24h', value: '24h' },
  { label: '7d', value: '7d' },
  { label: '30d', value: '30d' },
]

interface SeriesItem {
  name: string
  data: [number, number | null][]
  colorKey: 'brand' | 'telemetry' | 'ok' | 'warn' | 'ee'
}

interface ChartProps {
  series: SeriesItem[]
  format: (v: number) => string
  percent?: boolean
  range: MetricRange
}

function TimeChart({ series, format, percent, range }: ChartProps) {
  const { resolved } = useOpsHubTheme()
  const el = useRef<HTMLDivElement>(null)
  const chart = useRef<echarts.ECharts | null>(null)

  useLayoutEffect(() => {
    if (!el.current) return
    const c = echarts.init(el.current)
    c.group = CHART_GROUP
    echarts.connect(CHART_GROUP)
    chart.current = c
    const ro = new ResizeObserver(() => c.resize())
    ro.observe(el.current)
    return () => {
      ro.disconnect()
      c.dispose()
      chart.current = null
    }
  }, [])

  useLayoutEffect(() => {
    if (!chart.current) return
    const palette = getChartPalette()
    const multi = series.length > 1
    const now = Date.now()
    const rangeLong = range === '7d' || range === '30d'
    chart.current.setOption(
      {
        animation: false,
        grid: { left: 8, right: 16, top: multi ? 34 : 18, bottom: 26, containLabel: true },
        legend: multi
          ? { top: 0, right: 0, icon: 'roundRect', itemWidth: 12, itemHeight: 3, textStyle: { color: palette.textSecondary, fontSize: 11 } }
          : undefined,
        tooltip: {
          trigger: 'axis',
          backgroundColor: palette.surface,
          borderColor: palette.border,
          textStyle: { color: palette.textPrimary, fontSize: 12 },
          axisPointer: { type: 'cross', lineStyle: { color: palette.textMuted }, crossStyle: { color: palette.textMuted } },
          valueFormatter: (v: unknown) => (v == null ? '—' : format(v as number)),
        },
        dataZoom: [
          { type: 'inside', xAxisIndex: 0, filterMode: 'none' },
          {
            type: 'slider',
            xAxisIndex: 0,
            height: 14,
            bottom: 2,
            borderColor: palette.border,
            backgroundColor: palette.subtle,
            fillerColor: palette.brandSoft,
            handleSize: 12,
            showDetail: false,
          },
        ],
        xAxis: {
          type: 'time',
          min: now - RANGE_MS[range],
          max: now,
          axisLine: { lineStyle: { color: palette.border } },
          axisTick: { show: false },
          axisLabel: {
            color: palette.textMuted,
            fontSize: 11,
            hideOverlap: true,
            formatter: (v: number) => dayjs(v).format(rangeLong ? 'MM-DD HH:mm' : 'HH:mm'),
          },
          splitLine: { show: false },
        },
        yAxis: {
          type: 'value',
          min: 0,
          max: percent ? 100 : undefined,
          interval: percent ? 25 : undefined,
          splitNumber: 4,
          axisLabel: { color: palette.textMuted, fontSize: 11, formatter: (v: number) => format(v) },
          splitLine: { lineStyle: { color: palette.border, type: 'dashed' } },
        },
        series: series.map((s, idx) => {
          const stroke = palette[s.colorKey]
          return {
            name: s.name,
            type: 'line',
            data: s.data,
            showSymbol: false,
            symbolSize: 6,
            connectNulls: false,
            lineStyle: { width: 2, color: stroke },
            itemStyle: { color: stroke },
            emphasis: { focus: 'series' },
            areaStyle: !multi ? { color: stroke, opacity: 0.12 } : undefined,
            markPoint:
              idx === 0
                ? {
                    symbol: 'circle',
                    symbolSize: 6,
                    label: {
                      show: true,
                      position: 'top',
                      color: palette.textSecondary,
                      fontSize: 10,
                      formatter: (p: { value?: number }) => (typeof p.value === 'number' ? `峰值 ${format(p.value)}` : ''),
                    },
                    data: [{ type: 'max', name: '峰值' }],
                  }
                : undefined,
          }
        }),
      },
      { notMerge: true },
    )
  }, [series, format, percent, range, resolved])

  return <div ref={el} style={{ height: 220, width: '100%' }} />
}

const pct = (v: number) => `${v.toFixed(0)}%`
const rate = (v: number) => (!Number.isFinite(v) ? '未知' : v > 0 && v < 1 ? `${v.toFixed(1)} B/s` : `${formatBytes(v)}/s`)
const loadFmt = (v: number) => (Number.isFinite(v) ? v.toFixed(2) : '未知')

function toSeries(points: MetricPoint[], bucket: number, pick: (p: MetricPoint) => number | null) {
  const out: [number, number | null][] = []
  let prev: number | null = null
  for (const p of points) {
    if (prev !== null && p.ts - prev > bucket) out.push([(prev + bucket) * 1000, null])
    const value = pick(p)
    out.push([p.ts * 1000, value !== null && Number.isFinite(value) ? value : null])
    prev = p.ts
  }
  return out
}

function Panel({
  title,
  value,
  extra,
  children,
}: {
  title: string
  value?: string
  extra?: React.ReactNode
  children: React.ReactNode
}) {
  return (
    <Card
      size="small"
      title={title}
      extra={
        <Flex align="center" gap={8}>
          {extra}
          {value && (
            <Typography.Text strong className="oh-tabular" style={{ fontSize: 12.5 }}>
              {value}
            </Typography.Text>
          )}
        </Flex>
      }
    >
      {children}
    </Card>
  )
}

export default function MetricsPanel({ serverId }: { serverId: string }) {
  return <MetricsHistory key={serverId} serverId={serverId} />
}

function MetricsHistory({ serverId }: { serverId: string }) {
  const [range, setRange] = useState<MetricRange>('1h')
  const [diskOrLoad, setDiskOrLoad] = useState<'disk' | 'load'>('disk')
  const [data, setData] = useState<{ bucket: number; points: MetricPoint[] } | null>(null)
  const [fetching, setFetching] = useState(false)
  const [disks, setDisks] = useState<DiskMountPoint[]>([])
  const [error, setError] = useState('')
  const [refresh, setRefresh] = useState(0)
  const [now, setNow] = useState(Date.now())

  useEffect(() => {
    wave5Api
      .getServerDisks(serverId)
      .then((res) => setDisks(res.mounts ?? []))
      .catch(() => setDisks([]))
  }, [serverId, refresh])

  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 15000)
    return () => clearInterval(timer)
  }, [])

  useEffect(() => {
    let cancelled = false
    let sequence = 0
    let controller: AbortController | null = null
    const load = () => {
      const current = ++sequence
      controller?.abort()
      controller = new AbortController()
      setFetching(true)
      return api
        .metrics(serverId, range, controller.signal)
        .then((d) => {
          if (cancelled || current !== sequence) return
          if (
            !d ||
            !Number.isFinite(d.bucket) ||
            d.bucket <= 0 ||
            !Array.isArray(d.points) ||
            d.points.some((p) => !p || !Number.isFinite(p.ts) || p.ts <= 0)
          ) {
            throw new Error('invalid history')
          }
          setData(d)
          setError('')
          setNow(Date.now())
        })
        .catch(() => {
          if (!cancelled && current === sequence) {
            setData(null)
            setError('历史采样读取失败，不能以零值代替。请刷新重试。')
          }
        })
        .finally(() => {
          if (!cancelled && current === sequence) {
            setFetching(false)
          }
        })
    }
    setError('')
    void load()
    const t = setInterval(load, 60_000)
    return () => {
      cancelled = true
      controller?.abort()
      clearInterval(t)
    }
  }, [serverId, range, refresh])

  const charts = useMemo(() => {
    if (!data) return null
    const { points, bucket } = data
    const s = (pick: (p: MetricPoint) => number | null) => toSeries(points, bucket, pick)
    const last = points[points.length - 1]
    return {
      last,
      cpu: [{ name: 'CPU', data: s((p) => metricValue(p, 'cpu', { history: true }).percent), colorKey: 'brand' as const }],
      mem: [{ name: '内存', data: s((p) => metricValue(p, 'memory', { history: true }).percent), colorKey: 'telemetry' as const }],
      disk: [{ name: '根分区 /', data: s((p) => metricValue(p, 'disk', { history: true }).percent), colorKey: 'ok' as const }],
      load: [
        { name: '1m', data: s((p) => p.load1), colorKey: 'brand' as const },
        { name: '5m', data: s((p) => p.load5), colorKey: 'warn' as const },
        { name: '15m', data: s((p) => p.load15), colorKey: 'ee' as const },
      ],
      net: [
        { name: '下行 (RX)', data: s((p) => networkMetricValue(p, { history: true }).rx), colorKey: 'telemetry' as const },
        { name: '上行 (TX)', data: s((p) => networkMetricValue(p, { history: true }).tx), colorKey: 'ee' as const },
      ],
    }
  }, [data])

  const staleAfterMs = Math.max(180000, (data?.bucket ?? 0) * 2500)
  const latest = (kind: 'cpu' | 'memory' | 'disk') => metricValue(charts?.last, kind, { history: true, now, staleAfterMs })
  const valueLabel = (kind: 'cpu' | 'memory' | 'disk') => {
    const value = latest(kind)
    if (value.state !== 'valid') {
      return value.state === 'stale' ? '采样已陈旧' : value.state === 'unavailable' ? '不可用' : '未知'
    }
    return kind === 'cpu' ? pct(value.percent!) : `${formatBytes(value.used!)} / ${formatBytes(value.total!)}`
  }
  const network = networkMetricValue(charts?.last, { history: true, now, staleAfterMs })
  const networkLabel =
    network.state === 'valid'
      ? `↓ ${rate(network.rx!)}  ↑ ${rate(network.tx!)}`
      : network.state === 'stale'
        ? '采样已陈旧'
        : network.state === 'unavailable'
          ? '不可用'
          : '未知'
  const stale = Boolean(charts?.last && now - charts.last.ts * 1000 > staleAfterMs)

  return (
    <Flex vertical gap={14}>
      <Flex justify="space-between" align="center" wrap="wrap" gap={10}>
        <Flex align="center" gap={8} wrap="wrap">
          <Segmented options={RANGES} value={range} onChange={(v) => setRange(v as MetricRange)} />
          <StatusPill
            tone={stale ? 'warn' : 'ok'}
            label={charts?.last ? `最新采样 ${dayjs(charts.last.ts * 1000).format('HH:mm:ss')}` : '30 天历史遥测'}
            tooltip="保留 30 天历史采样；缺失或无效采样段保持断点不补零；四图悬停时间轴自动联动，支持滚轮/底部滑块缩放。"
          />
        </Flex>
        <Button size="small" icon={<ReloadOutlined />} loading={fetching} onClick={() => setRefresh((n) => n + 1)}>
          刷新历史
        </Button>
      </Flex>

      {error && <IncidentBanner severity="error" title={error} dismissible={false} />}
      {!error && stale && <IncidentBanner severity="warning" title="历史采样已陈旧，不代表当前实时资源水位。" />}

      {!error && !charts ? (
        <Flex justify="center" style={{ padding: 48 }}>
          <Spin />
        </Flex>
      ) : !error && charts && !charts.last ? (
        <Empty description="暂无历史数据，Agent 上线后每分钟记录一次" />
      ) : !error && charts ? (
        /* Symmetric 2x2 ECharts Grid */
        <Row gutter={[14, 14]}>
          <Col xs={24} xl={12}>
            <Panel title="CPU 使用率" value={valueLabel('cpu')}>
              <TimeChart series={charts.cpu} format={pct} percent range={range} />
            </Panel>
          </Col>
          <Col xs={24} xl={12}>
            <Panel title="内存使用率" value={valueLabel('memory')}>
              <TimeChart series={charts.mem} format={pct} percent range={range} />
            </Panel>
          </Col>
          <Col xs={24} xl={12}>
            <Panel
              title={diskOrLoad === 'disk' ? '磁盘使用率 (/)' : '系统负载 (Load)'}
              value={diskOrLoad === 'disk' ? valueLabel('disk') : stale ? '采样已陈旧' : loadFmt(charts.last.load1)}
              extra={
                <Segmented
                  size="small"
                  value={diskOrLoad}
                  onChange={(v) => setDiskOrLoad(v as 'disk' | 'load')}
                  options={[
                    { value: 'disk', label: '磁盘' },
                    { value: 'load', label: '负载' },
                  ]}
                />
              }
            >
              {diskOrLoad === 'disk' ? (
                <TimeChart series={charts.disk} format={pct} percent range={range} />
              ) : (
                <TimeChart series={charts.load} format={loadFmt} range={range} />
              )}
            </Panel>
          </Col>
          <Col xs={24} xl={12}>
            <Panel title="网络流量" value={networkLabel}>
              <TimeChart series={charts.net} format={rate} range={range} />
            </Panel>
          </Col>
        </Row>
      ) : null}

      {disks.length > 0 && (
        <Card size="small" title={`多磁盘分区、Inode 与实时 IOPS (${disks.length} 个挂载点)`}>
          <Table<DiskMountPoint>
            rowKey="mount_point"
            size="small"
            dataSource={disks}
            pagination={false}
            scroll={{ x: 'max-content' }}
            columns={[
              { title: '挂载点', dataIndex: 'mount_point', render: (m: string) => <strong className="oh-mono">{m}</strong> },
              { title: '设备 / 文件系统', key: 'dev', render: (_, d) => <span className="oh-mono" style={{ fontSize: 12 }}>{d.device} ({d.fs_type})</span> },
              {
                title: '容量使用率',
                key: 'usage',
                width: 210,
                render: (_, d) => {
                  const usedPct = d.total_bytes > 0 ? Math.round((d.used_bytes / d.total_bytes) * 100) : 0
                  return (
                    <Flex align="center" gap={8}>
                      <Progress percent={usedPct} size="small" status={usedPct >= 85 ? 'exception' : 'normal'} style={{ width: 90, margin: 0 }} />
                      <span className="oh-mono oh-tabular" style={{ fontSize: 11.5 }}>{formatBytes(d.used_bytes)} / {formatBytes(d.total_bytes)}</span>
                    </Flex>
                  )
                },
              },
              {
                title: 'Inode',
                key: 'inode',
                width: 85,
                render: (_, d) => {
                  const pctVal = d.inodes_total > 0 ? (d.inodes_used / d.inodes_total) * 100 : 0
                  return <span className="oh-mono oh-tabular">{pctVal.toFixed(1)}%</span>
                },
              },
              {
                title: '读写吞吐 (R/W)',
                key: 'rw',
                width: 170,
                render: (_, d) => <span className="oh-mono oh-tabular" style={{ fontSize: 11.5 }}>{formatBytes(d.read_bytes_rate)}/s · {formatBytes(d.write_bytes_rate)}/s</span>,
              },
              {
                title: 'IOPS (R/W)',
                key: 'iops',
                width: 110,
                render: (_, d) => <span className="oh-mono oh-tabular">{Math.round(d.read_iops)} / {Math.round(d.write_iops)}</span>,
              },
            ]}
          />
        </Card>
      )}
    </Flex>
  )
}
