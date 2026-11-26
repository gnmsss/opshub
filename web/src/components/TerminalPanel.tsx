import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { App, Button, Drawer, Flex, Input, Progress, Switch, Tabs, Tooltip, Typography } from 'antd'
import {
  ArrowUpOutlined,
  ClearOutlined,
  CodeOutlined,
  DeleteOutlined,
  DownloadOutlined,
  FileOutlined,
  FolderOpenOutlined,
  FolderOutlined,
  FullscreenExitOutlined,
  FullscreenOutlined,
  MinusOutlined,
  PlusOutlined,
  ReloadOutlined,
  SendOutlined,
  SoundOutlined,
  UploadOutlined,
} from '@ant-design/icons'

import { api, formatBytes, uploadFile, type FileEntry } from '../api'
import { useCapabilities } from '../contexts/CapabilitiesContext'
import { wave5Api, type TerminalSnippet } from '../services/wave5Api'
import StatusPill from './common/StatusPill'
import TerminalView, { type TerminalViewHandle } from './TerminalView'

type ConnState = 'connecting' | 'open' | 'closed'

interface Session {
  key: string
  title: string
}

let seq = 0
const newSession = (): Session => ({ key: `t${++seq}`, title: `终端 ${seq}` })

function joinRemotePath(dir: string, name: string) {
  return dir === '/' ? `/${name}` : `${dir}/${name}`
}

function parentRemoteDir(p: string) {
  if (p === '/' || !p) return '/'
  const idx = p.lastIndexOf('/')
  return idx <= 0 ? '/' : p.slice(0, idx)
}

/** Multiple terminal sessions to one server, with server-backed command snippets, broadcast input, SFTP sidebar & EE REC slot. */
export default function TerminalPanel({ serverId, visible }: { serverId: string; visible: boolean }) {
  const { message } = App.useApp()
  const { capabilities } = useCapabilities()
  const [sessions, setSessions] = useState<Session[]>(() => [newSession()])
  const [activeKey, setActiveKey] = useState(sessions[0].key)
  const [fontSize, setFontSize] = useState(14)
  const [fullscreen, setFullscreen] = useState(false)
  const [connStates, setConnStates] = useState<Record<string, ConnState>>(() => ({ [sessions[0].key]: 'connecting' }))
  const [snippetsOpen, setSnippetsOpen] = useState(false)
  const [snippetQuery, setSnippetQuery] = useState('')
  const [snippets, setSnippets] = useState<TerminalSnippet[]>([])
  const [snippetsLoading, setSnippetsLoading] = useState(false)
  const [newTitle, setNewTitle] = useState('')
  const [newCategory, setNewCategory] = useState('自定义')
  const [newCommand, setNewCommand] = useState('')
  const [broadcastMode, setBroadcastMode] = useState(false)
  const [broadcastCmd, setBroadcastCmd] = useState('')

  // Collapsible SFTP File Sidebar
  const [sftpOpen, setSftpOpen] = useState(false)
  const [sftpPath, setSftpPath] = useState('/')
  const [sftpEntries, setSftpEntries] = useState<FileEntry[]>([])
  const [sftpLoading, setSftpLoading] = useState(false)
  const [sftpUploadPct, setSftpUploadPct] = useState<number | null>(null)
  const sftpInputRef = useRef<HTMLInputElement>(null)

  const handles = useRef<Record<string, TerminalViewHandle | null>>({})

  const loadSnippets = useCallback(async () => {
    setSnippetsLoading(true)
    try {
      const res = await wave5Api.listTerminalSnippets()
      setSnippets(res.snippets ?? [])
    } catch {
      // keep current snippets on error
    } finally {
      setSnippetsLoading(false)
    }
  }, [])

  const loadSftpDir = useCallback(
    async (targetPath: string) => {
      setSftpLoading(true)
      try {
        const res = await api.listFiles(serverId, targetPath)
        setSftpPath(res.path)
        setSftpEntries(res.entries)
      } catch (e) {
        message.error((e as Error).message)
      } finally {
        setSftpLoading(false)
      }
    },
    [serverId, message],
  )

  useEffect(() => {
    if (snippetsOpen) void loadSnippets()
  }, [snippetsOpen, loadSnippets])

  useEffect(() => {
    if (sftpOpen) void loadSftpDir(sftpPath)
  }, [sftpOpen, loadSftpDir, sftpPath])

  const handleSftpUpload = async (files: FileList | null) => {
    if (!files || files.length === 0) return
    for (const file of Array.from(files)) {
      setSftpUploadPct(0)
      try {
        await uploadFile(serverId, joinRemotePath(sftpPath, file.name), file, true, setSftpUploadPct)
        message.success(`SFTP 已上传 ${file.name}`)
      } catch (e) {
        message.error(`上传 ${file.name} 失败：${(e as Error).message}`)
      }
    }
    setSftpUploadPct(null)
    if (sftpInputRef.current) sftpInputRef.current.value = ''
    void loadSftpDir(sftpPath)
  }

  const add = () => {
    const s = newSession()
    setSessions((list) => [...list, s])
    setConnStates((prev) => ({ ...prev, [s.key]: 'connecting' }))
    setActiveKey(s.key)
  }

  const remove = (key: string) => {
    const idx = sessions.findIndex((s) => s.key === key)
    let next = sessions.filter((s) => s.key === key)
    if (next.length === 0) next = [newSession()]
    setSessions(next)
    setConnStates((prev) => {
      const copy = { ...prev }
      delete copy[key]
      for (const s of next) {
        if (!copy[s.key]) copy[s.key] = 'connecting'
      }
      return copy
    })
    if (key === activeKey) setActiveKey((next[Math.max(0, idx - 1)] ?? next[0]).key)
  }

  const setTitle = (key: string, title: string) =>
    setSessions((list) => list.map((s) => (s.key === key ? { ...s, title: title.slice(0, 40) || s.title } : s)))

  const activeHandle = () => handles.current[activeKey]
  const activeConnState: ConnState = connStates[activeKey] ?? 'connecting'
  const openTabCount = sessions.filter((s) => connStates[s.key] === 'open').length

  const filteredSnippets = useMemo(() => {
    const q = snippetQuery.trim().toLowerCase()
    if (!q) return snippets
    return snippets.filter(
      (s) =>
        s.name.toLowerCase().includes(q) ||
        s.command.toLowerCase().includes(q) ||
        s.category.toLowerCase().includes(q),
    )
  }, [snippets, snippetQuery])

  const sendSnippet = (command: string, execute: boolean) => {
    const payload = execute ? `${command}\n` : command
    if (broadcastMode) {
      let sent = 0
      for (const s of sessions) {
        if (connStates[s.key] === 'open' && handles.current[s.key]) {
          handles.current[s.key]!.sendInput(payload)
          sent++
        }
      }
      if (sent === 0) return message.warning('当前没有已连接就绪的终端标签')
      message.success(`已向 ${sent} 个终端标签广播命令`)
      setSnippetsOpen(false)
      return
    }
    const handle = activeHandle()
    if (!handle || activeConnState !== 'open') {
      message.warning('当前终端尚未连接就绪')
      return
    }
    handle.sendInput(payload)
    setSnippetsOpen(false)
  }

  const sendBroadcastInput = () => {
    const cmd = broadcastCmd.trim()
    if (!cmd) return
    let sent = 0
    for (const s of sessions) {
      if (connStates[s.key] === 'open' && handles.current[s.key]) {
        handles.current[s.key]!.sendInput(`${cmd}\n`)
        sent++
      }
    }
    if (sent === 0) message.warning('没有已连接就绪的终端标签')
    else setBroadcastCmd('')
  }

  const addCustomSnippet = async () => {
    const name = newTitle.trim()
    const command = newCommand.trim()
    if (!name || !command) return
    try {
      await wave5Api.createTerminalSnippet({ name, category: newCategory.trim() || '自定义', command })
      setNewTitle('')
      setNewCommand('')
      message.success('命令片段已保存到服务端')
      void loadSnippets()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const deleteCustomSnippet = async (id: string) => {
    try {
      await wave5Api.deleteTerminalSnippet(id)
      message.success('已删除片段')
      void loadSnippets()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const paneHeight = fullscreen ? 'calc(100dvh - 82px)' : 'clamp(340px, calc(100dvh - 300px), 760px)'

  return (
    <div
      style={
        fullscreen
          ? {
              position: 'fixed',
              inset: 0,
              zIndex: 1000,
              background: 'var(--oh-bg-canvas)',
              padding: 14,
              display: 'flex',
              flexDirection: 'column',
            }
          : undefined
      }
    >
      {broadcastMode && (
        <Flex
          className="oh-broadcast-banner"
          align="center"
          justify="space-between"
          gap={10}
          wrap="wrap"
          style={{ marginBottom: 8 }}
        >
          <Flex align="center" gap={8}>
            <SoundOutlined />
            <span>同步广播模式已开启（将同时向 {openTabCount} 个在线终端标签发送指令）</span>
          </Flex>
          <Flex gap={6} style={{ flex: 1, maxWidth: 460 }}>
            <Input
              size="small"
              className="oh-mono"
              placeholder="输入要同步广播到所有终端标签的命令并回车…"
              value={broadcastCmd}
              onChange={(e) => setBroadcastCmd(e.target.value)}
              onPressEnter={sendBroadcastInput}
            />
            <Button size="small" type="primary" icon={<SendOutlined />} onClick={sendBroadcastInput}>
              广播执行
            </Button>
          </Flex>
        </Flex>
      )}

      <Flex gap={10} align="stretch" style={{ minWidth: 0 }}>
        <div style={{ flex: 1, minWidth: 0 }}>
          <Tabs
            type="editable-card"
            size="small"
            activeKey={activeKey}
            onChange={setActiveKey}
            onEdit={(key, action) => (action === 'add' ? add() : remove(key as string))}
            tabBarExtraContent={
              <Flex align="center" gap={6} wrap="wrap">
                <StatusPill
                  tone={activeConnState === 'open' ? 'ok' : activeConnState === 'connecting' ? 'brand' : 'err'}
                  label={activeConnState === 'open' ? 'PTY 已直连' : activeConnState === 'connecting' ? '连接中…' : '已断开'}
                />
                {capabilities.features.terminal_record && (
                  <StatusPill
                    tone="ee"
                    dot={false}
                    tooltip="密码输入自动脱敏 · 仅覆盖 PTY 主通道 · 分块 AEAD 加密"
                    label={
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                        <span className="oh-rec-pulse" />
                        REC 录像审计中
                      </span>
                    }
                  />
                )}
                <Tooltip title="开启后可向当前打开的所有终端标签同步广播命令">
                  <Flex align="center" gap={4} style={{ padding: '0 4px' }}>
                    <Switch size="small" checked={broadcastMode} onChange={setBroadcastMode} />
                    <span style={{ fontSize: 12 }}>广播输入</span>
                  </Flex>
                </Tooltip>
                <Tooltip title="展开/收起 SFTP 文件侧边栏">
                  <Button
                    size="small"
                    type={sftpOpen ? 'primary' : 'default'}
                    icon={<FolderOpenOutlined />}
                    onClick={() => setSftpOpen((v) => !v)}
                  >
                    SFTP 侧边栏
                  </Button>
                </Tooltip>
                <Tooltip title="常用命令片段">
                  <Button size="small" icon={<CodeOutlined />} onClick={() => setSnippetsOpen(true)}>
                    命令片段
                  </Button>
                </Tooltip>
                <Tooltip title="缩小字号">
                  <Button size="small" icon={<MinusOutlined />} onClick={() => setFontSize((f) => Math.max(11, f - 1))} />
                </Tooltip>
                <span className="oh-mono oh-tabular" style={{ fontSize: 11.5, color: 'var(--oh-text-muted)' }}>
                  {fontSize}px
                </span>
                <Tooltip title="增大字号">
                  <Button size="small" icon={<PlusOutlined />} onClick={() => setFontSize((f) => Math.min(22, f + 1))} />
                </Tooltip>
                <Tooltip title="清屏">
                  <Button size="small" icon={<ClearOutlined />} onClick={() => activeHandle()?.clear()} />
                </Tooltip>
                <Tooltip title="重新连接">
                  <Button size="small" icon={<ReloadOutlined />} onClick={() => activeHandle()?.reconnect()} />
                </Tooltip>
                <Tooltip title={fullscreen ? '退出全屏' : '全屏终端'}>
                  <Button
                    size="small"
                    icon={fullscreen ? <FullscreenExitOutlined /> : <FullscreenOutlined />}
                    onClick={() => setFullscreen((v) => !v)}
                  />
                </Tooltip>
              </Flex>
            }
            items={sessions.map((s) => ({
              key: s.key,
              label: s.title,
              children: (
                <div style={{ height: paneHeight }}>
                  <TerminalView
                    ref={(inst) => {
                      handles.current[s.key] = inst
                    }}
                    serverId={serverId}
                    active={visible && s.key === activeKey}
                    fontSize={fontSize}
                    onTitle={(t) => setTitle(s.key, t)}
                    onStateChange={(st) => {
                      setConnStates((prev) => (prev[s.key] === st ? prev : { ...prev, [s.key]: st }))
                    }}
                  />
                </div>
              ),
            }))}
          />
        </div>

        {sftpOpen && (
          <div
            style={{
              width: 340,
              maxWidth: '42vw',
              flexShrink: 0,
              height: paneHeight,
              marginTop: 40,
              border: '1px solid var(--oh-border)',
              borderRadius: 8,
              background: 'var(--oh-bg-surface)',
              display: 'flex',
              flexDirection: 'column',
              overflow: 'hidden',
            }}
          >
            <Flex
              justify="space-between"
              align="center"
              gap={6}
              style={{
                padding: '8px 10px',
                borderBottom: '1px solid var(--oh-border)',
                background: 'var(--oh-bg-subtle)',
              }}
            >
              <Flex align="center" gap={6} style={{ minWidth: 0 }}>
                <Button
                  size="small"
                  type="text"
                  icon={<ArrowUpOutlined />}
                  disabled={sftpPath === '/'}
                  onClick={() => void loadSftpDir(parentRemoteDir(sftpPath))}
                />
                <Typography.Text strong className="oh-mono" ellipsis style={{ fontSize: 12 }} title={sftpPath}>
                  {sftpPath}
                </Typography.Text>
              </Flex>
              <Flex gap={4} style={{ flexShrink: 0 }}>
                <Tooltip title="上传文件到当前目录">
                  <Button size="small" type="primary" icon={<UploadOutlined />} onClick={() => sftpInputRef.current?.click()} />
                </Tooltip>
                <Tooltip title="刷新目录">
                  <Button size="small" icon={<ReloadOutlined />} loading={sftpLoading} onClick={() => void loadSftpDir(sftpPath)} />
                </Tooltip>
              </Flex>
              <input ref={sftpInputRef} type="file" multiple hidden onChange={(e) => void handleSftpUpload(e.target.files)} />
            </Flex>
            {sftpUploadPct !== null && (
              <div style={{ padding: '4px 10px' }}>
                <Progress percent={sftpUploadPct} size="small" status="active" style={{ margin: 0 }} />
              </div>
            )}
            <div style={{ flex: 1, minHeight: 0, overflow: 'auto', padding: 6 }}>
              {sftpEntries.length === 0 ? (
                <Typography.Text type="secondary" style={{ fontSize: 12, padding: 10, display: 'block' }}>
                  {sftpLoading ? '正在加载目录…' : '目录为空'}
                </Typography.Text>
              ) : (
                <Flex vertical gap={2}>
                  {sftpEntries.map((entry) => (
                    <Flex
                      key={entry.path}
                      align="center"
                      justify="space-between"
                      gap={6}
                      style={{
                        padding: '5px 7px',
                        borderRadius: 6,
                        cursor: entry.is_dir ? 'pointer' : 'default',
                      }}
                      onClick={() => {
                        if (entry.is_dir) void loadSftpDir(entry.path)
                      }}
                    >
                      <Flex align="center" gap={6} style={{ minWidth: 0 }}>
                        {entry.is_dir ? (
                          <FolderOutlined style={{ color: 'var(--oh-brand)', flexShrink: 0 }} />
                        ) : (
                          <FileOutlined style={{ color: 'var(--oh-text-muted)', flexShrink: 0 }} />
                        )}
                        <Typography.Text ellipsis style={{ fontSize: 12 }} className="oh-mono">
                          {entry.name}
                        </Typography.Text>
                      </Flex>
                      <Flex align="center" gap={4} style={{ flexShrink: 0 }}>
                        {!entry.is_dir && (
                          <>
                            <span className="oh-tabular" style={{ fontSize: 11, color: 'var(--oh-text-muted)' }}>
                              {formatBytes(entry.size)}
                            </span>
                            <Tooltip title="下载文件">
                              <Button
                                size="small"
                                type="text"
                                icon={<DownloadOutlined />}
                                onClick={(e) => {
                                  e.stopPropagation()
                                  window.open(api.downloadUrl(serverId, entry.path), '_blank', 'noopener,noreferrer')
                                }}
                              />
                            </Tooltip>
                          </>
                        )}
                      </Flex>
                    </Flex>
                  ))}
                </Flex>
              )}
            </div>
          </div>
        )}
      </Flex>

      <Drawer
        title="常用命令片段"
        open={snippetsOpen}
        onClose={() => setSnippetsOpen(false)}
        width={460}
        styles={{ wrapper: { maxWidth: '100vw' } }}
        extra={<Button size="small" icon={<ReloadOutlined />} loading={snippetsLoading} onClick={() => void loadSnippets()} />}
      >
        <Flex vertical gap={12}>
          <Input.Search
            placeholder="搜索运维命令或关键字…"
            allowClear
            value={snippetQuery}
            onChange={(e) => setSnippetQuery(e.target.value)}
          />

          <div
            style={{
              padding: 10,
              borderRadius: 8,
              background: 'var(--oh-bg-subtle)',
              border: '1px solid var(--oh-border)',
            }}
          >
            <Typography.Text strong style={{ display: 'block', marginBottom: 8, fontSize: 12.5 }}>
              新增团队共享命令片段（云端持久化）
            </Typography.Text>
            <Flex vertical gap={8}>
              <Flex gap={8}>
                <Input
                  size="small"
                  style={{ flex: 2 }}
                  placeholder="片段名称（如：重载 Nginx）"
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                />
                <Input
                  size="small"
                  style={{ flex: 1 }}
                  placeholder="分类"
                  value={newCategory}
                  onChange={(e) => setNewCategory(e.target.value)}
                />
              </Flex>
              <Input
                size="small"
                className="oh-mono"
                placeholder="命令内容（如：nginx -t && systemctl reload nginx）"
                value={newCommand}
                onChange={(e) => setNewCommand(e.target.value)}
                onPressEnter={() => void addCustomSnippet()}
              />
              <Button
                size="small"
                type="primary"
                disabled={!newTitle.trim() || !newCommand.trim()}
                onClick={() => void addCustomSnippet()}
                style={{ alignSelf: 'flex-start' }}
              >
                保存片段
              </Button>
            </Flex>
          </div>

          <Flex vertical gap={8}>
            {filteredSnippets.map((item) => (
              <div
                key={item.id}
                style={{
                  padding: '10px 12px',
                  borderRadius: 8,
                  background: 'var(--oh-bg-subtle)',
                  border: '1px solid var(--oh-border)',
                }}
              >
                <Flex justify="space-between" align="center" gap={8} style={{ marginBottom: 4 }}>
                  <Flex align="center" gap={6}>
                    <Typography.Text strong style={{ fontSize: 12.5 }}>
                      {item.name}
                    </Typography.Text>
                    <StatusPill tone={item.is_builtin ? 'neutral' : 'brand'} dot={false} label={item.category || '默认'} />
                  </Flex>
                  {!item.is_builtin && (
                    <Button
                      size="small"
                      type="text"
                      danger
                      icon={<DeleteOutlined />}
                      onClick={() => void deleteCustomSnippet(item.id)}
                    />
                  )}
                </Flex>
                <pre
                  className="oh-code-surface"
                  style={{ margin: '6px 0 8px', padding: '6px 8px', overflowX: 'auto', fontSize: 11.5 }}
                >
                  {item.command}
                </pre>
                <Flex gap={6}>
                  <Button
                    size="small"
                    type="primary"
                    icon={<SendOutlined />}
                    disabled={!broadcastMode && activeConnState !== 'open'}
                    onClick={() => sendSnippet(item.command, true)}
                  >
                    {broadcastMode ? '广播执行' : '直接执行'}
                  </Button>
                  <Button
                    size="small"
                    disabled={!broadcastMode && activeConnState !== 'open'}
                    onClick={() => sendSnippet(item.command, false)}
                  >
                    填入终端
                  </Button>
                </Flex>
              </div>
            ))}
          </Flex>
        </Flex>
      </Drawer>
    </div>
  )
}
