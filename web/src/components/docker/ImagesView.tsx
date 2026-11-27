import { useRequestScope } from '../../hooks/useRequestScope'
import { useScopedModal } from '../../hooks/useScopedModal'
import { effectiveServerId } from '../../hostScope.mjs'
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { App, Button, Checkbox, Flex, Input, Modal, Select, Space, Table, Tag, Tooltip, Typography } from 'antd'
import {
  ClearOutlined,
  CloudDownloadOutlined,
  DeleteOutlined,
  DownloadOutlined,
  ReloadOutlined,
  UploadOutlined,
} from '@ant-design/icons'
import dayjs from 'dayjs'

import { api, dockerApi, formatBytes, streams, type DockerImage, type Server } from '../../api'
import { wave5Api } from '../../services/wave5Api'
import StreamOutput, { type StreamJob } from '../StreamOutput'

/** Images on one server, plus pulling an image onto many servers at once. */
export default function ImagesView({ serverId: fixedServer }: { serverId?: string }) {
  const { message } = App.useApp()
  const [servers, setServers] = useState<Server[]>([])
  const [localServerId, setServerId] = useState<string>()
  const serverId = effectiveServerId(fixedServer, localServerId)
  const reads = useRequestScope(serverId)
  const modal = useScopedModal(serverId)
  const [images, setImages] = useState<DockerImage[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [pullOpen, setPullOpen] = useState(false)
  const [pullImage, setPullImage] = useState('')
  const [pullTargets, setPullTargets] = useState<string[]>([])
  const effectivePullTargets = fixedServer ? [fixedServer] : pullTargets
  const [job, setJob] = useState<StreamJob | null>(null)
  const [importingTar, setImportingTar] = useState(false)
  const tarInputRef = useRef<HTMLInputElement>(null)

  useLayoutEffect(() => {
    setImages([]); setError(null); setPullOpen(false); setPullTargets([])
  }, [serverId])

  useEffect(() => {
    let current = true
    api.listServers().then((list) => {
      if (!current) return
      const online = list.filter((s) => s.online)
      setServers(online)
      if (!fixedServer && online.length > 0) setServerId((cur) => cur ?? online[0].id)
    }).catch(() => {})
    return () => { current = false }
  }, [fixedServer])

  const load = useCallback(async () => {
    if (!serverId) return
    const lease = reads.begin()
    if (!lease.current()) return
    setLoading(true)
    try {
      const list = await dockerApi.images(serverId)
      if (!lease.current()) return
      setImages(list)
      setError(null)
    } catch (e) {
      if (!lease.current()) return
      setImages([])
      setError((e as Error).message)
    } finally {
      if (lease.current()) setLoading(false)
    }
  }, [serverId, reads])

  useEffect(() => {
    load()
  }, [load])

  const remove = (img: DockerImage) => {
    let force = false
    const name = img.tags[0] ?? img.id.slice(7, 19)
    modal.confirm({
      title: `删除镜像 ${name}？`,
      content: (
        <Space orientation="vertical">
          {img.in_use > 0 && (
            <Typography.Text type="warning">有 {img.in_use} 个容器正在使用该镜像（含已停止的容器）。</Typography.Text>
          )}
          <Checkbox onChange={(e) => (force = e.target.checked)}>强制删除</Checkbox>
        </Space>
      ),
      okText: '删除',
      okButtonProps: { danger: true },
      onOk: async () => {
        try {
          await dockerApi.removeImage(serverId!, img.id, force)
          message.success('已删除')
          load()
        } catch (e) {
          message.error((e as Error).message)
        }
      },
    })
  }

  const prune = () =>
    modal.confirm({
      title: '清理悬空镜像？',
      content: '删除所有没有标签、也没有被容器使用的镜像（通常是旧版本残留），释放磁盘空间。',
      okText: '清理',
      onOk: async () => {
        try {
          const r = await dockerApi.pruneImages(serverId!)
          message.success(`已释放 ${formatBytes(r.reclaimed)}`)
          load()
        } catch (e) {
          message.error((e as Error).message)
        }
      },
    })

  const startPull = () => {
    const image = pullImage.trim()
    if (!image || effectivePullTargets.length === 0) return
    const targets = [...effectivePullTargets]
    setPullOpen(false)
    setJob({
      title: `拉取镜像 ${image}`,
      servers: servers.filter((s) => targets.includes(s.id)).map((s) => ({ id: s.id, name: s.name })),
      run: (on) => streams.pull(image, targets, on),
    })
  }

  const total = images.reduce((n, i) => n + i.size, 0)

  return (
    <Flex vertical gap={12}>
      <Flex gap={8} wrap align="center">
        {!fixedServer && (
          <Select
            style={{ width: 220 }}
            value={serverId}
            onChange={setServerId}
            placeholder="选择服务器"
            options={servers.map((s) => ({ value: s.id, label: s.name }))}
          />
        )}
        <Typography.Text type="secondary" className="oh-tabular">
          {images.length} 个镜像，共 {formatBytes(total)}
        </Typography.Text>
        <div style={{ flex: 1 }} />
        <Tooltip title="刷新">
          <Button icon={<ReloadOutlined />} onClick={load} />
        </Tooltip>
        <Button
          icon={<UploadOutlined />}
          loading={importingTar}
          disabled={!serverId || !!error}
          onClick={() => tarInputRef.current?.click()}
        >
          导入镜像 tar
        </Button>
        <Button icon={<ClearOutlined />} onClick={prune} disabled={!serverId || !!error}>
          清理悬空镜像
        </Button>
        <Button
          type="primary"
          icon={<CloudDownloadOutlined />}
          onClick={() => {
            setPullTargets(serverId ? [serverId] : [])
            setPullOpen(true)
          }}
        >
          拉取镜像
        </Button>
      </Flex>
      {error && <Typography.Text type="danger">{error}</Typography.Text>}
      <Table
        rowKey="id"
        size="middle"
        loading={loading}
        dataSource={images}
        pagination={{ pageSize: 50, hideOnSinglePage: true }}
        columns={[
          {
            title: '镜像',
            key: 'tags',
            render: (_, img) =>
              img.dangling ? (
                <Typography.Text type="secondary">&lt;悬空镜像&gt;</Typography.Text>
              ) : (
                <Flex vertical>
                  {img.tags.map((t) => (
                    <Typography.Text key={t} copyable={{ text: t }}>
                      {t}
                    </Typography.Text>
                  ))}
                </Flex>
              ),
          },
          {
            title: 'ID',
            dataIndex: 'id',
            width: 130,
            render: (id: string) => <Typography.Text code>{id.replace('sha256:', '').slice(0, 12)}</Typography.Text>,
          },
          {
            title: '大小',
            dataIndex: 'size',
            width: 110,
            sorter: (a, b) => a.size - b.size,
            render: (n: number) => <span className="oh-tabular">{formatBytes(n)}</span>,
          },
          {
            title: '使用中',
            dataIndex: 'in_use',
            width: 100,
            render: (n: number) => (n > 0 ? <Tag color="blue">{n} 个容器</Tag> : <Typography.Text type="secondary">未使用</Typography.Text>),
          },
          {
            title: '创建时间',
            dataIndex: 'created',
            width: 170,
            sorter: (a, b) => a.created - b.created,
            render: (t: number) => <span className="oh-tabular">{dayjs.unix(t).format('YYYY-MM-DD HH:mm')}</span>,
          },
          {
            title: '操作',
            key: 'actions',
            width: 110,
            render: (_, img) => (
              <Space size={0}>
                <Tooltip title="导出镜像 tar">
                  <Button
                    type="text"
                    icon={<DownloadOutlined />}
                    disabled={!serverId}
                    onClick={() => {
                      if (!serverId) return
                      const ref = img.tags[0] || img.id
                      window.open(wave5Api.imageExportUrl(serverId, ref), '_blank', 'noopener,noreferrer')
                    }}
                  />
                </Tooltip>
                <Button type="text" danger icon={<DeleteOutlined />} onClick={() => remove(img)} />
              </Space>
            ),
          },
        ]}
      />
      <input
        ref={tarInputRef}
        type="file"
        accept=".tar,.tar.gz,.tgz"
        hidden
        onChange={async (e) => {
          const f = e.target.files?.[0]
          e.target.value = ''
          if (!f || !serverId) return
          setImportingTar(true)
          try {
            const res = await wave5Api.importImageTar(serverId, f)
            message.success(`镜像导入成功：${res.output || f.name}`)
            void load()
          } catch (err) {
            message.error((err as Error).message)
          } finally {
            setImportingTar(false)
          }
        }}
      />

      <Modal
        open={pullOpen}
        title="拉取镜像"
        onCancel={() => setPullOpen(false)}
        onOk={startPull}
        okText="拉取"
        okButtonProps={{ disabled: !pullImage.trim() || effectivePullTargets.length === 0 }}
      >
        <Space orientation="vertical" style={{ width: '100%' }}>
          <Input
            placeholder="例如 nginx:1.27、redis:7-alpine、registry.example.com/app:v2"
            value={pullImage}
            onChange={(e) => setPullImage(e.target.value)}
            onPressEnter={startPull}
            autoFocus
          />
          <Select
            mode="multiple"
            style={{ width: '100%' }}
            placeholder="拉取到哪些服务器（可多选）"
            value={effectivePullTargets}
            disabled={!!fixedServer}
            onChange={setPullTargets}
            options={servers.filter(s => !fixedServer || s.id === fixedServer).map((s) => ({ value: s.id, label: s.name }))}
          />
        </Space>
      </Modal>
      <StreamOutput
        job={job}
        onClose={() => {
          setJob(null)
          load()
        }}
      />
    </Flex>
  )
}
