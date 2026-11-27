import { useRequestScope } from '../hooks/useRequestScope'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  App,
  Breadcrumb,
  Button,
  Checkbox,
  Drawer,
  Dropdown,
  Flex,
  Form,
  Input,
  Modal,
  Popconfirm,
  Progress,
  Radio,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Tooltip,
  Typography,
} from 'antd'
import type { MenuProps, TableColumnsType } from 'antd'
import {
  ArrowLeftOutlined,
  CloudDownloadOutlined,
  CopyOutlined,
  DeleteOutlined,
  DownloadOutlined,
  EditOutlined,
  FileAddOutlined,
  FileOutlined,
  FileZipOutlined,
  FolderAddOutlined,
  FolderOpenOutlined,
  FolderOutlined,
  HomeOutlined,
  LockOutlined,
  MoreOutlined,
  ReloadOutlined,
  RestOutlined,
  RollbackOutlined,
  ScissorOutlined,
  SearchOutlined,
  SendOutlined,
  UploadOutlined,
} from '@ant-design/icons'
import dayjs from 'dayjs'

import { api, formatBytes, uploadFile, type FileEntry, type Server } from '../api'
import {
  wave2Api,
  type FileSearchHit,
  type FileTrashRecord,
} from '../services/wave2Api'
import { wave5Api, type DistributeFilesResult } from '../services/wave5Api'
import {
  matrixToOctal,
  matrixToSymbolic,
  normalizeOctalMode,
  octalToMatrix,
  toggleMatrixBit,
  type ChmodBit,
  type ChmodRole,
} from '../chmodMatrix.mjs'
import DangerConfirmModal from './common/DangerConfirmModal'
import IncidentBanner from './common/IncidentBanner'
import StatusPill from './common/StatusPill'
import FileEditor from './FileEditor'

const CHMOD_ROLES: { key: ChmodRole; label: string }[] = [
  { key: 'owner', label: '所有者 (Owner)' },
  { key: 'group', label: '所属组 (Group)' },
  { key: 'other', label: '其他用户 (Other)' },
]

const CHMOD_BITS: { key: ChmodBit; label: string }[] = [
  { key: 'r', label: '读取 (r · 4)' },
  { key: 'w', label: '写入 (w · 2)' },
  { key: 'x', label: '执行 (x · 1)' },
]

const CHMOD_PRESETS = ['0644', '0755', '0600', '0700'] as const

function ChmodModal({
  file,
  onClose,
  onSave,
}: {
  file: FileEntry | null
  onClose: () => void
  onSave: (mode: string, recursive: boolean) => Promise<void>
}) {
  const [mode, setMode] = useState('0644')
  const [recursive, setRecursive] = useState(false)
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    if (!file) return
    const fallback = file.is_dir ? '0755' : '0644'
    setMode(normalizeOctalMode(file.mode || '') ?? fallback)
    setRecursive(false)
  }, [file])

  const matrix = useMemo(() => octalToMatrix(mode), [mode])
  const normalizedMode = useMemo(() => normalizeOctalMode(mode), [mode])
  const symbolic = useMemo(() => (matrix ? matrixToSymbolic(matrix) : null), [matrix])

  const handleToggle = (role: ChmodRole, bit: ChmodBit, checked: boolean) => {
    const base = matrix ?? octalToMatrix(file?.is_dir ? '0755' : '0644')!
    setMode(matrixToOctal(toggleMatrixBit(base, role, bit, checked)))
  }

  const submit = async () => {
    if (!normalizedMode) return
    setSaving(true)
    try {
      await onSave(normalizedMode, recursive)
      onClose()
    } finally {
      setSaving(false)
    }
  }

  return (
    <Modal
      open={file !== null}
      title={`修改权限：${file?.name ?? ''}`}
      onCancel={onClose}
      onOk={() => void submit()}
      confirmLoading={saving}
      okText="应用权限"
      okButtonProps={{ disabled: !normalizedMode }}
      destroyOnHidden
      width={500}
    >
      <Flex vertical gap={14}>
        <table
          style={{
            width: '100%',
            borderCollapse: 'collapse',
            fontSize: 13,
          }}
        >
          <thead>
            <tr>
              <th style={{ textAlign: 'left', padding: '6px 8px', borderBottom: '1px solid var(--oh-border)' }}>
                权限对象
              </th>
              {CHMOD_BITS.map((b) => (
                <th
                  key={b.key}
                  style={{ textAlign: 'center', padding: '6px 8px', borderBottom: '1px solid var(--oh-border)' }}
                >
                  {b.label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {CHMOD_ROLES.map((r) => (
              <tr key={r.key}>
                <td style={{ padding: '8px', borderBottom: '1px solid var(--oh-border)' }}>
                  <Typography.Text>{r.label}</Typography.Text>
                </td>
                {CHMOD_BITS.map((b) => (
                  <td
                    key={b.key}
                    style={{ textAlign: 'center', padding: '8px', borderBottom: '1px solid var(--oh-border)' }}
                  >
                    <Checkbox
                      aria-label={`${r.label} ${b.label}`}
                      checked={Boolean(matrix?.[r.key][b.key])}
                      onChange={(e) => handleToggle(r.key, b.key, e.target.checked)}
                    />
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>

        <Flex align="center" gap={10} wrap="wrap">
          <div style={{ flex: 1, minWidth: 160 }}>
            <Typography.Text style={{ fontSize: 12.5 }}>八进制权限位（如 0644 / 0755）</Typography.Text>
            <Input
              className="oh-mono"
              style={{ marginTop: 4 }}
              maxLength={4}
              status={mode.trim() && !normalizedMode ? 'error' : undefined}
              value={mode}
              onChange={(e) => setMode(e.target.value)}
              onPressEnter={() => void submit()}
            />
          </div>
          <Flex vertical gap={4} align="flex-start">
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>符号预览</Typography.Text>
            <StatusPill
              tone={symbolic ? 'brand' : 'err'}
              dot={false}
              label={symbolic ? `${symbolic} (${normalizedMode})` : '无效八进制'}
              mono
            />
          </Flex>
        </Flex>

        <Flex align="center" gap={6} wrap="wrap">
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>常用预设：</Typography.Text>
          {CHMOD_PRESETS.map((preset) => (
            <Button
              key={preset}
              size="small"
              type={normalizedMode === preset ? 'primary' : 'default'}
              onClick={() => setMode(preset)}
            >
              {preset}
            </Button>
          ))}
        </Flex>

        {file?.is_dir && (
          <Checkbox checked={recursive} onChange={(e) => setRecursive(e.target.checked)}>
            递归应用到子目录和文件 (chmod -R)
          </Checkbox>
        )}
      </Flex>
    </Modal>
  )
}

interface Props {
  serverId: string
  online?: boolean
  /** Controlled externally so parent (or URL) can bookmark a directory. */
  initialPath?: string
}

const ARCHIVE_RE = /\.(zip|tar\.gz|tgz|tar)$/i

function joinPath(dir: string, name: string) {
  return dir === '/' ? `/${name}` : `${dir}/${name}`
}

function parentDir(p: string) {
  if (p === '/' || !p) return '/'
  const i = p.lastIndexOf('/')
  return i <= 0 ? '/' : p.slice(0, i)
}

function baseName(p: string) {
  const parts = p.split('/').filter(Boolean)
  return parts[parts.length - 1] ?? p
}

function isEditable(f: FileEntry) {
  return !f.is_dir && !f.is_symlink && f.size <= 2 * 1024 * 1024
}

function isArchive(f: FileEntry) {
  return !f.is_dir && ARCHIVE_RE.test(f.name)
}

export default function FileManager({ serverId, online = true, initialPath = '/' }: Props) {
  const { message } = App.useApp()
  const actions = useRequestScope(serverId)
  const [path, setPath] = useState(initialPath)
  const [entries, setEntries] = useState<FileEntry[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [showHidden, setShowHidden] = useState(false)
  const [filter, setFilter] = useState('')
  const [selected, setSelected] = useState<string[]>([])
  const [pathInput, setPathInput] = useState<string | null>(null)

  // Modals / Drawers
  const [creating, setCreating] = useState<'dir' | 'file' | null>(null)
  const [createName, setCreateName] = useState('')
  const [renaming, setRenaming] = useState<FileEntry | null>(null)
  const [renameVal, setRenameVal] = useState('')
  const [editing, setEditing] = useState<string | null>(null)
  const [chmodTarget, setChmodTarget] = useState<FileEntry | null>(null)
  const [permDeleteTargets, setPermDeleteTargets] = useState<string[] | null>(null)
  const [uploadPct, setUploadPct] = useState<number | null>(null)

  // Wave 2: Compress / Extract / Copy-Move / Search / Remote Download / Recycle Bin
  const [compressOpen, setCompressOpen] = useState(false)
  const [compressPaths, setCompressPaths] = useState<string[]>([])
  const [compressFormat, setCompressFormat] = useState<'tar.gz' | 'zip'>('tar.gz')
  const [compressOutput, setCompressOutput] = useState('')
  const [compressBusy, setCompressBusy] = useState(false)

  const [extractTarget, setExtractTarget] = useState<FileEntry | null>(null)
  const [extractDest, setExtractDest] = useState('')
  const [extractOverwrite, setExtractOverwrite] = useState(false)
  const [extractBusy, setExtractBusy] = useState(false)

  const [copyMove, setCopyMove] = useState<{ mode: 'copy' | 'move'; source: FileEntry } | null>(null)
  const [copyMoveDest, setCopyMoveDest] = useState('')
  const [copyMoveOverwrite, setCopyMoveOverwrite] = useState(false)
  const [copyMoveBusy, setCopyMoveBusy] = useState(false)

  const [searchOpen, setSearchOpen] = useState(false)
  const [searchForm] = Form.useForm()
  const [searchBusy, setSearchBusy] = useState(false)
  const [searchHits, setSearchHits] = useState<FileSearchHit[]>([])
  const [searchTruncated, setSearchTruncated] = useState(false)

  const [dlOpen, setDlOpen] = useState(false)
  const [dlForm] = Form.useForm()
  const [dlBusy, setDlBusy] = useState(false)

  const [trashOpen, setTrashOpen] = useState(false)
  const [trashLoading, setTrashLoading] = useState(false)
  const [trashItems, setTrashItems] = useState<FileTrashRecord[]>([])
  const [trashTotalBytes, setTrashTotalBytes] = useState(0)
  const [emptyTrashConfirm, setEmptyTrashConfirm] = useState(false)

  // Wave 5B: Cross-host file distribution
  const [distOpen, setDistOpen] = useState(false)
  const [distServers, setDistServers] = useState<Server[]>([])
  const [distForm] = Form.useForm()
  const [distBusy, setDistBusy] = useState(false)
  const [distResult, setDistResult] = useState<DistributeFilesResult | null>(null)

  const fileInputRef = useRef<HTMLInputElement>(null)

  const load = useCallback(
    async (target: string) => {
      if (!online) return
      setLoading(true)
      setError(null)
      try {
        const res = await api.listFiles(serverId, target)
        setPath(res.path)
        setEntries(res.entries)
        setSelected([])
      } catch (e) {
        setError((e as Error).message)
      } finally {
        setLoading(false)
      }
    },
    [serverId, online],
  )

  const loadTrash = useCallback(async () => {
    if (!online) return
    setTrashLoading(true)
    try {
      const res = await wave2Api.listTrash(serverId)
      setTrashItems(Array.isArray(res.items) ? res.items : [])
      setTrashTotalBytes(res.total_bytes || 0)
    } catch {
      // handled globally
    } finally {
      setTrashLoading(false)
    }
  }, [online, serverId])

  useEffect(() => {
    void load(initialPath)
  }, [load, initialPath])

  useEffect(() => {
    if (trashOpen) void loadTrash()
  }, [trashOpen, loadTrash])

  const visible = useMemo(() => {
    let list = entries
    if (!showHidden) list = list.filter((e) => !e.name.startsWith('.'))
    if (filter.trim()) {
      const q = filter.trim().toLowerCase()
      list = list.filter((e) => e.name.toLowerCase().includes(q))
    }
    return list
  }, [entries, showHidden, filter])

  const run = async (fn: () => Promise<unknown>, okMsg: string) => {
    try {
      await fn()
      message.success(okMsg)
      void load(path)
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const moveToTrash = async (paths: string[]) => {
    if (paths.length === 0) return
    try {
      await wave2Api.trashFiles(serverId, { paths })
      message.success(`已移入回收站（${paths.length} 项）`)
      void load(path)
    } catch {
      // handled globally
    }
  }

  const doCreate = async () => {
    const name = createName.trim()
    if (!name || name.includes('/')) {
      message.warning('名称不能为空或包含 /')
      return
    }
    const target = joinPath(path, name)
    if (creating === 'dir') {
      await run(() => api.mkdir(serverId, target), '目录已创建')
    } else {
      await run(() => api.writeFile(serverId, target, ''), '文件已创建')
      setEditing(target)
    }
    setCreating(null)
    setCreateName('')
  }

  const doRename = async () => {
    if (!renaming) return
    const name = renameVal.trim()
    if (!name || name === renaming.name || name.includes('/')) return setRenaming(null)
    const dst = joinPath(parentDir(renaming.path), name)
    await run(() => api.rename(serverId, renaming.path, dst), '已重命名')
    setRenaming(null)
  }

  const onUpload = async (files: FileList | null) => {
    if (!files || files.length === 0) return
    for (const file of Array.from(files)) {
      setUploadPct(0)
      try {
        await uploadFile(serverId, joinPath(path, file.name), file, true, setUploadPct)
        message.success(`已上传 ${file.name}`)
      } catch (e) {
        message.error(`上传 ${file.name} 失败：${(e as Error).message}`)
      }
    }
    setUploadPct(null)
    if (fileInputRef.current) fileInputRef.current.value = ''
    void load(path)
  }

  const openCompress = (paths: string[]) => {
    if (paths.length === 0) return
    const first = baseName(paths[0])
    const stem = paths.length === 1 ? first : 'archive'
    setCompressPaths(paths)
    setCompressFormat('tar.gz')
    setCompressOutput(joinPath(path, `${stem}.tar.gz`))
    setCompressOpen(true)
  }

  const doCompress = async () => {
    const out = compressOutput.trim()
    if (!out) return message.warning('请填写输出归档路径')
    setCompressBusy(true)
    try {
      const res = await wave2Api.compressFiles(serverId, {
        source_paths: compressPaths,
        destination_path: out,
        format: compressFormat,
      })
      message.success(`已生成归档 ${res.destination_path}（${res.entries_count} 项，${formatBytes(res.bytes_written)}）`)
      setCompressOpen(false)
      void load(path)
    } catch {
      // handled globally
    } finally {
      setCompressBusy(false)
    }
  }

  const openExtract = (entry: FileEntry) => {
    setExtractTarget(entry)
    setExtractDest(path)
    setExtractOverwrite(false)
  }

  const doExtract = async () => {
    if (!extractTarget) return
    const dest = extractDest.trim() || path
    setExtractBusy(true)
    try {
      const res = await wave2Api.extractFile(serverId, {
        archive_path: extractTarget.path,
        destination_dir: dest,
        overwrite: extractOverwrite,
      })
      message.success(`已解压 ${res.entries_count} 项至 ${res.destination_dir}`)
      setExtractTarget(null)
      void load(path)
    } catch {
      // handled globally
    } finally {
      setExtractBusy(false)
    }
  }

  const openCopyMove = (mode: 'copy' | 'move', source: FileEntry) => {
    setCopyMove({ mode, source })
    setCopyMoveDest(
      mode === 'copy'
        ? joinPath(parentDir(source.path), `${source.name}.copy`)
        : joinPath(path, source.name),
    )
    setCopyMoveOverwrite(false)
  }

  const doCopyMove = async () => {
    if (!copyMove) return
    const to = copyMoveDest.trim()
    if (!to) return message.warning('请填写目标路径')
    setCopyMoveBusy(true)
    try {
      if (copyMove.mode === 'copy') {
        await wave2Api.copyFile(serverId, { from: copyMove.source.path, to, overwrite: copyMoveOverwrite })
        message.success(`已复制到 ${to}`)
      } else {
        await wave2Api.moveFile(serverId, { from: copyMove.source.path, to, overwrite: copyMoveOverwrite })
        message.success(`已移动到 ${to}`)
      }
      setCopyMove(null)
      void load(path)
    } catch {
      // handled globally
    } finally {
      setCopyMoveBusy(false)
    }
  }

  const doSearch = async () => {
    const lease = actions.begin()
    const v = await searchForm.validateFields()
    if (!lease.current()) return
    if (!v.name_pattern?.trim() && !v.content_query?.trim()) {
      message.warning('请至少填写文件名匹配或文件内容关键字')
      return
    }
    setSearchBusy(true)
    try {
      const res = await wave2Api.searchFiles(serverId, {
        root_dir: v.root_dir?.trim() || path,
        name_pattern: v.name_pattern?.trim() || undefined,
        content_query: v.content_query?.trim() || undefined,
        is_regex: Boolean(v.is_regex),
        case_sensitive: Boolean(v.case_sensitive),
        max_depth: 10,
        max_results: 200,
      })
      setSearchHits(Array.isArray(res.hits) ? res.hits : [])
      setSearchTruncated(Boolean(res.truncated))
    } catch {
      // handled globally
    } finally {
      setSearchBusy(false)
    }
  }

  const doRemoteDownload = async () => {
    const lease = actions.begin()
    const v = await dlForm.validateFields()
    if (!lease.current()) return
    setDlBusy(true)
    try {
      const res = await wave2Api.downloadURLToServer(serverId, {
        url: String(v.url).trim(),
        destination_path: String(v.destination_path).trim(),
        overwrite: Boolean(v.overwrite),
        expected_sha256: v.expected_sha256?.trim() || undefined,
      })
      message.success(`远程下载完成：${res.destination_path}（${formatBytes(res.bytes_written)}）`)
      setDlOpen(false)
      dlForm.resetFields()
      void load(path)
    } catch {
      // handled globally
    } finally {
      setDlBusy(false)
    }
  }

  const breadcrumbs = useMemo(() => {
    const parts = path.split('/').filter(Boolean)
    return [
      { title: <HomeOutlined />, path: '/' },
      ...parts.map((p, i) => ({
        title: p,
        path: '/' + parts.slice(0, i + 1).join('/'),
      })),
    ]
  }, [path])

  const rowMenu = (f: FileEntry): MenuProps['items'] => [
    ...(isEditable(f) ? [{ key: 'edit', icon: <EditOutlined />, label: '在线编辑', onClick: () => setEditing(f.path) }] : []),
    ...(!f.is_dir
      ? [
          {
            key: 'dl',
            icon: <DownloadOutlined />,
            label: '下载到本地',
            onClick: () => window.open(api.downloadUrl(serverId, f.path), '_blank'),
          },
        ]
      : []),
    ...(isArchive(f)
      ? [{ key: 'extract', icon: <FolderOpenOutlined />, label: '在线解压', onClick: () => openExtract(f) }]
      : []),
    { key: 'compress', icon: <FileZipOutlined />, label: '压缩打包', onClick: () => openCompress([f.path]) },
    { key: 'copy', icon: <CopyOutlined />, label: '复制到…', onClick: () => openCopyMove('copy', f) },
    { key: 'move', icon: <ScissorOutlined />, label: '移动到…', onClick: () => openCopyMove('move', f) },
    {
      key: 'rename',
      icon: <EditOutlined />,
      label: '重命名',
      onClick: () => {
        setRenaming(f)
        setRenameVal(f.name)
      },
    },
    { key: 'chmod', icon: <LockOutlined />, label: '权限 (chmod)', onClick: () => setChmodTarget(f) },
    { type: 'divider' as const },
    {
      key: 'trash',
      icon: <RestOutlined />,
      label: '移入回收站（可恢复）',
      onClick: () => void moveToTrash([f.path]),
    },
    {
      key: 'del',
      icon: <DeleteOutlined />,
      label: '彻底永久删除',
      danger: true,
      onClick: () => setPermDeleteTargets([f.path]),
    },
  ]

  const columns: TableColumnsType<FileEntry> = [
    {
      title: '名称',
      dataIndex: 'name',
      sorter: (a, b) => Number(b.is_dir) - Number(a.is_dir) || a.name.localeCompare(b.name),
      render: (_, f) => (
        <Space size={8}>
          {f.is_dir ? (
            <FolderOutlined style={{ color: 'var(--oh-brand)' }} />
          ) : isArchive(f) ? (
            <FileZipOutlined style={{ color: 'var(--oh-warn)' }} />
          ) : (
            <FileOutlined style={{ color: 'var(--oh-text-muted)' }} />
          )}
          <Typography.Link
            onClick={() => {
              if (f.is_dir) void load(f.path)
              else if (isEditable(f)) setEditing(f.path)
              else message.info('该文件过大或为符号链接，请通过操作菜单下载')
            }}
          >
            {f.name}
          </Typography.Link>
          {f.is_symlink && (
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              → {f.link_target}
            </Typography.Text>
          )}
        </Space>
      ),
    },
    {
      title: '大小',
      dataIndex: 'size',
      width: 100,
      sorter: (a, b) => a.size - b.size,
      render: (s: number, f) => (
        <span className="oh-mono oh-tabular" style={{ fontSize: 12 }}>
          {f.is_dir ? '—' : formatBytes(s)}
        </span>
      ),
    },
    {
      title: '权限',
      dataIndex: 'mode_string',
      width: 125,
      render: (m: string, f) => (
        <Tooltip title={`点击修改权限 (${f.mode})`}>
          <Typography.Text
            className="oh-mono oh-tabular"
            style={{ fontSize: 12, cursor: 'pointer', color: 'var(--oh-text-secondary)' }}
            onClick={() => setChmodTarget(f)}
          >
            {m}
          </Typography.Text>
        </Tooltip>
      ),
    },
    {
      title: '所有者',
      key: 'owner',
      width: 120,
      render: (_, f) => (
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {f.owner}:{f.group}
        </Typography.Text>
      ),
    },
    {
      title: '修改时间',
      dataIndex: 'mod_time',
      width: 145,
      sorter: (a, b) => a.mod_time - b.mod_time,
      render: (t: number) => (
        <span className="oh-mono oh-tabular" style={{ fontSize: 12, color: 'var(--oh-text-secondary)' }}>
          {dayjs.unix(t).format('MM-DD HH:mm:ss')}
        </span>
      ),
    },
    {
      title: '',
      key: 'actions',
      width: 56,
      align: 'right',
      render: (_, f) => (
        <Dropdown menu={{ items: rowMenu(f) }} trigger={['click']}>
          <Button type="text" size="small" icon={<MoreOutlined />} />
        </Dropdown>
      ),
    },
  ]

  if (!online) {
    return (
      <IncidentBanner
        severity="warning"
        dismissible={false}
        title="该主机当前离线，文件管理暂不可用。"
      />
    )
  }

  return (
    <Flex vertical gap={10}>
      {/* Path bar */}
      <Flex gap={8} align="center" wrap="wrap">
        <Button icon={<ArrowLeftOutlined />} disabled={path === '/'} onClick={() => void load(parentDir(path))} />
        <div
          style={{
            flex: 1,
            minWidth: 220,
            padding: '4px 10px',
            border: '1px solid var(--oh-border)',
            borderRadius: 6,
            background: 'var(--oh-bg-elevated)',
          }}
        >
          {pathInput !== null ? (
            <Input
              size="small"
              variant="borderless"
              autoFocus
              className="oh-mono"
              value={pathInput}
              onChange={(e) => setPathInput(e.target.value)}
              onPressEnter={() => {
                const target = pathInput.trim() || '/'
                setPathInput(null)
                void load(target)
              }}
              onBlur={() => setPathInput(null)}
            />
          ) : (
            <div onDoubleClick={() => setPathInput(path)} style={{ cursor: 'text' }} title="双击直接输入路径">
              <Breadcrumb
                items={breadcrumbs.map((b) => ({
                  title: (
                    <a
                      onClick={(e) => {
                        e.preventDefault()
                        void load(b.path)
                      }}
                    >
                      {b.title}
                    </a>
                  ),
                }))}
              />
            </div>
          )}
        </div>
        <Input.Search
          placeholder="当前目录筛选"
          allowClear
          size="small"
          style={{ width: 150 }}
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
        <Checkbox checked={showHidden} onChange={(e) => setShowHidden(e.target.checked)}>
          隐藏文件
        </Checkbox>
      </Flex>

      {/* Action toolbar */}
      <Flex justify="space-between" align="center" wrap="wrap" gap={8}>
        <Space wrap size={6}>
          <Button size="small" icon={<ReloadOutlined />} onClick={() => void load(path)}>
            刷新
          </Button>
          <Button size="small" icon={<FolderAddOutlined />} onClick={() => setCreating('dir')}>
            新建文件夹
          </Button>
          <Button size="small" icon={<FileAddOutlined />} onClick={() => setCreating('file')}>
            新建文件
          </Button>
          <Button size="small" icon={<UploadOutlined />} type="primary" onClick={() => fileInputRef.current?.click()}>
            上传
          </Button>
          <Button
            size="small"
            icon={<CloudDownloadOutlined />}
            onClick={() => {
              dlForm.setFieldsValue({ destination_path: joinPath(path, 'download.bin'), overwrite: false })
              setDlOpen(true)
            }}
          >
            远程下载
          </Button>
          <Button
            size="small"
            icon={<SearchOutlined />}
            onClick={() => {
              searchForm.setFieldsValue({ root_dir: path, is_regex: false, case_sensitive: false })
              setSearchOpen(true)
            }}
          >
            全目录搜索
          </Button>
          <Button size="small" icon={<RestOutlined />} onClick={() => setTrashOpen(true)}>
            回收站
          </Button>
          <Button
            size="small"
            icon={<SendOutlined />}
            onClick={() => {
              setDistResult(null)
              api.listServers().then((s) => setDistServers(s.filter((x) => x.online))).catch(() => {})
              const src = selected.length === 1 ? selected[0] : ''
              distForm.setFieldsValue({
                source_path: src,
                destination_path: src || joinPath(path, 'distributed.conf'),
                mode: '0644',
                overwrite: true,
              })
              setDistOpen(true)
            }}
          >
            跨机分发
          </Button>
          <input ref={fileInputRef} type="file" multiple hidden onChange={(e) => void onUpload(e.target.files)} />
        </Space>

        {selected.length > 0 && (
          <Space size={6} wrap>
            <StatusPill tone="brand" dot={false} label={`已选 ${selected.length} 项`} />
            <Button size="small" icon={<FileZipOutlined />} onClick={() => openCompress(selected)}>
              打包压缩
            </Button>
            <Button size="small" icon={<RestOutlined />} onClick={() => void moveToTrash(selected)}>
              移入回收站
            </Button>
            <Button size="small" danger icon={<DeleteOutlined />} onClick={() => setPermDeleteTargets(selected)}>
              永久删除
            </Button>
          </Space>
        )}
      </Flex>

      {uploadPct !== null && <Progress percent={uploadPct} size="small" status="active" />}
      {error && <IncidentBanner severity="error" title={error} dismissible={false} />}

      <Table
        rowKey="path"
        size="small"
        loading={loading}
        columns={columns}
        dataSource={visible}
        rowSelection={{
          selectedRowKeys: selected,
          onChange: (keys) => setSelected(keys as string[]),
        }}
        pagination={false}
        scroll={{ x: 'max-content' }}
        locale={{ emptyText: '目录为空' }}
      />

      {/* Create dir / file */}
      <Modal
        open={creating !== null}
        title={creating === 'dir' ? '新建文件夹' : '新建文件'}
        onCancel={() => {
          setCreating(null)
          setCreateName('')
        }}
        onOk={() => void doCreate()}
        okText="创建"
        destroyOnHidden
      >
        <Input
          autoFocus
          className="oh-mono"
          placeholder={creating === 'dir' ? '目录名' : '文件名（如 .env）'}
          value={createName}
          onChange={(e) => setCreateName(e.target.value)}
          onPressEnter={() => void doCreate()}
        />
      </Modal>

      {/* Rename */}
      <Modal
        open={renaming !== null}
        title={`重命名 ${renaming?.name ?? ''}`}
        onCancel={() => setRenaming(null)}
        onOk={() => void doRename()}
        okText="确定"
        destroyOnHidden
      >
        <Input
          autoFocus
          className="oh-mono"
          value={renameVal}
          onChange={(e) => setRenameVal(e.target.value)}
          onPressEnter={() => void doRename()}
        />
      </Modal>

      {/* Compress */}
      <Modal
        open={compressOpen}
        title={`打包压缩（${compressPaths.length} 项）`}
        onCancel={() => setCompressOpen(false)}
        onOk={() => void doCompress()}
        confirmLoading={compressBusy}
        okText="开始打包"
        destroyOnHidden
      >
        <Flex vertical gap={12}>
          <Radio.Group
            optionType="button"
            value={compressFormat}
            onChange={(e) => {
              const fmt = e.target.value as 'tar.gz' | 'zip'
              setCompressFormat(fmt)
              setCompressOutput((prev) => prev.replace(/\.(tar\.gz|zip)$/i, '') + '.' + fmt)
            }}
            options={[
              { value: 'tar.gz', label: 'tar.gz（Linux 推荐）' },
              { value: 'zip', label: 'zip（跨平台）' },
            ]}
          />
          <div>
            <Typography.Text style={{ fontSize: 12.5 }}>输出文件路径</Typography.Text>
            <Input
              className="oh-mono"
              style={{ marginTop: 4 }}
              value={compressOutput}
              onChange={(e) => setCompressOutput(e.target.value)}
            />
          </div>
          <pre
            className="oh-code-surface"
            style={{ maxHeight: 120, overflow: 'auto', margin: 0, padding: 8, fontSize: 11.5 }}
          >
            {compressPaths.join('\n')}
          </pre>
        </Flex>
      </Modal>

      {/* Extract */}
      <Modal
        open={extractTarget !== null}
        title={`在线解压：${extractTarget?.name ?? ''}`}
        onCancel={() => setExtractTarget(null)}
        onOk={() => void doExtract()}
        confirmLoading={extractBusy}
        okText="解压"
        destroyOnHidden
      >
        <Flex vertical gap={12}>
          <div>
            <Typography.Text style={{ fontSize: 12.5 }}>解压目标目录（纯 Go 安全路径边界校验，拦截 Zip-Slip）</Typography.Text>
            <Input
              className="oh-mono"
              style={{ marginTop: 4 }}
              value={extractDest}
              onChange={(e) => setExtractDest(e.target.value)}
            />
          </div>
          <Checkbox checked={extractOverwrite} onChange={(e) => setExtractOverwrite(e.target.checked)}>
            覆盖目标目录中的同名文件
          </Checkbox>
        </Flex>
      </Modal>

      {/* Copy / Move */}
      <Modal
        open={copyMove !== null}
        title={copyMove?.mode === 'copy' ? `复制：${copyMove.source.name}` : `移动：${copyMove?.source.name ?? ''}`}
        onCancel={() => setCopyMove(null)}
        onOk={() => void doCopyMove()}
        confirmLoading={copyMoveBusy}
        okText={copyMove?.mode === 'copy' ? '确认复制' : '确认移动'}
        destroyOnHidden
      >
        <Flex vertical gap={12}>
          <Typography.Text className="oh-mono" type="secondary" style={{ fontSize: 12 }}>
            源路径：{copyMove?.source.path}
          </Typography.Text>
          <div>
            <Typography.Text style={{ fontSize: 12.5 }}>目标完整路径</Typography.Text>
            <Input
              className="oh-mono"
              style={{ marginTop: 4 }}
              value={copyMoveDest}
              onChange={(e) => setCopyMoveDest(e.target.value)}
              onPressEnter={() => void doCopyMove()}
            />
          </div>
          <Checkbox checked={copyMoveOverwrite} onChange={(e) => setCopyMoveOverwrite(e.target.checked)}>
            若目标已存在则覆盖
          </Checkbox>
        </Flex>
      </Modal>

      {/* Remote URL Download */}
      <Modal
        open={dlOpen}
        title="远程 URL 下载到服务器"
        onCancel={() => setDlOpen(false)}
        onOk={() => void doRemoteDownload()}
        confirmLoading={dlBusy}
        okText="开始下载"
        destroyOnHidden
      >
        <div style={{ marginBottom: 12 }}>
          <IncidentBanner
            severity="info"
            dismissible={false}
            title="Agent 直接拉取公网 HTTP/HTTPS 资源并内置 SSRF 防护（禁止内网/环回/云元数据地址）。"
          />
        </div>
        <Form form={dlForm} layout="vertical">
          <Form.Item
            name="url"
            label="源 URL"
            rules={[{ required: true, message: '请输入 HTTP/HTTPS URL' }, { pattern: /^https?:\/\/\S+$/, message: '需以 http:// 或 https:// 开头' }]}
          >
            <Input className="oh-mono" placeholder="https://example.com/release.tar.gz" />
          </Form.Item>
          <Form.Item
            name="destination_path"
            label="保存到服务器路径"
            rules={[{ required: true, message: '请填写目标文件路径' }]}
          >
            <Input className="oh-mono" placeholder="/opt/release.tar.gz" />
          </Form.Item>
          <Form.Item name="expected_sha256" label="期望 SHA-256 校验和（可选）">
            <Input className="oh-mono" placeholder="64 位十六进制 SHA-256" />
          </Form.Item>
          <Form.Item name="overwrite" valuePropName="checked">
            <Checkbox>覆盖同名目标文件</Checkbox>
          </Form.Item>
        </Form>
      </Modal>

      {/* Search Drawer */}
      <Drawer
        open={searchOpen}
        title="全目录文件与内容搜索"
        width={760}
        styles={{ wrapper: { maxWidth: '100vw' } }}
        onClose={() => setSearchOpen(false)}
      >
        <Flex vertical gap={12}>
          <Form form={searchForm} layout="vertical" onFinish={() => void doSearch()}>
            <Flex gap={8} wrap="wrap">
              <Form.Item name="root_dir" label="搜索根目录" style={{ flex: 1, minWidth: 180, marginBottom: 8 }}>
                <Input className="oh-mono" placeholder="/var/www" />
              </Form.Item>
              <Form.Item name="name_pattern" label="文件名匹配 (Glob / Regex)" style={{ flex: 1, minWidth: 180, marginBottom: 8 }}>
                <Input className="oh-mono" placeholder="*.conf 或 nginx" />
              </Form.Item>
            </Flex>
            <Form.Item name="content_query" label="文件内容关键字（可选，跳过二进制与 >4MiB 文件）" style={{ marginBottom: 8 }}>
              <Input className="oh-mono" placeholder="server_name 或 DB_HOST" />
            </Form.Item>
            <Flex justify="space-between" align="center" wrap="wrap" gap={8}>
              <Space size={16}>
                <Form.Item name="is_regex" valuePropName="checked" style={{ marginBottom: 0 }}>
                  <Switch size="small" />
                </Form.Item>
                <span style={{ fontSize: 12.5 }}>正则表达式</span>
                <Form.Item name="case_sensitive" valuePropName="checked" style={{ marginBottom: 0 }}>
                  <Switch size="small" />
                </Form.Item>
                <span style={{ fontSize: 12.5 }}>区分大小写</span>
              </Space>
              <Button type="primary" htmlType="submit" icon={<SearchOutlined />} loading={searchBusy}>
                开始搜索
              </Button>
            </Flex>
          </Form>

          {searchTruncated && (
            <StatusPill tone="warn" label="命中结果超过 200 条已截断，请缩小目录或关键词范围" />
          )}

          <Table<FileSearchHit>
            rowKey={(r) => `${r.path}:${r.line_number ?? 0}`}
            size="small"
            loading={searchBusy}
            pagination={{ pageSize: 20, hideOnSinglePage: true }}
            scroll={{ x: 'max-content' }}
            dataSource={searchHits}
            locale={{ emptyText: '暂无搜索结果' }}
            columns={[
              {
                title: '路径',
                dataIndex: 'path',
                render: (p: string, r) => (
                  <Flex vertical gap={2}>
                    <Typography.Link
                      className="oh-mono"
                      style={{ fontSize: 12 }}
                      onClick={() => {
                        setSearchOpen(false)
                        if (r.is_dir) void load(r.path)
                        else setEditing(r.path)
                      }}
                    >
                      {p}
                    </Typography.Link>
                    {r.line_preview && (
                      <span className="oh-mono" style={{ fontSize: 11, color: 'var(--oh-text-muted)' }}>
                        L{r.line_number}: {r.line_preview}
                      </span>
                    )}
                  </Flex>
                ),
              },
              {
                title: '大小',
                dataIndex: 'size',
                width: 90,
                render: (s: number, r) => (
                  <span className="oh-mono oh-tabular">{r.is_dir ? '目录' : formatBytes(s)}</span>
                ),
              },
            ]}
          />
        </Flex>
      </Drawer>

      {/* Recycle Bin Drawer */}
      <Drawer
        open={trashOpen}
        title={
          <Flex align="center" gap={8}>
            <span>文件回收站</span>
            <StatusPill tone="neutral" dot={false} label={`${trashItems.length} 项 · ${formatBytes(trashTotalBytes)}`} mono />
          </Flex>
        }
        width={760}
        styles={{ wrapper: { maxWidth: '100vw' } }}
        onClose={() => setTrashOpen(false)}
        extra={
          <Space>
            <Button size="small" icon={<ReloadOutlined />} loading={trashLoading} onClick={() => void loadTrash()}>
              刷新
            </Button>
            <Button
              size="small"
              danger
              disabled={trashItems.length === 0}
              onClick={() => setEmptyTrashConfirm(true)}
            >
              清空回收站
            </Button>
          </Space>
        }
      >
        <Table<FileTrashRecord>
          rowKey="id"
          size="small"
          loading={trashLoading}
          pagination={{ pageSize: 20, hideOnSinglePage: true }}
          scroll={{ x: 'max-content' }}
          dataSource={trashItems}
          locale={{ emptyText: '回收站为空' }}
          columns={[
            {
              title: '原路径',
              dataIndex: 'original_path',
              render: (p: string, r) => (
                <Flex vertical gap={2}>
                  <Space size={6}>
                    {r.is_dir ? <Tag>目录</Tag> : null}
                    <span className="oh-mono" style={{ fontSize: 12 }}>{p}</span>
                  </Space>
                  <span style={{ fontSize: 11, color: 'var(--oh-text-muted)' }}>
                    操作人：{r.deleted_by || '—'} · 过期自动清理：{dayjs.unix(r.expires_at).format('MM-DD HH:mm')}
                  </span>
                </Flex>
              ),
            },
            {
              title: '大小',
              dataIndex: 'size_bytes',
              width: 90,
              render: (s: number) => <span className="oh-mono oh-tabular">{formatBytes(s)}</span>,
            },
            {
              title: '删除时间',
              dataIndex: 'deleted_at',
              width: 135,
              render: (ts: number) => (
                <span className="oh-mono oh-tabular" style={{ fontSize: 12 }}>
                  {dayjs.unix(ts).format('MM-DD HH:mm:ss')}
                </span>
              ),
            },
            {
              title: '操作',
              key: 'a',
              width: 135,
              render: (_, item) => (
                <Space size={4}>
                  <Button
                    size="small"
                    type="link"
                    icon={<RollbackOutlined />}
                    onClick={async () => {
                      try {
                        const res = await wave2Api.restoreTrashItem(serverId, item.id, false)
                        message.success(`已恢复至 ${res.restored_path}`)
                        void loadTrash()
                        void load(path)
                      } catch {
                        // handled globally
                      }
                    }}
                  >
                    恢复
                  </Button>
                  <Popconfirm
                    title="彻底删除此回收站项目？不可恢复。"
                    onConfirm={async () => {
                      await wave2Api.deleteTrashItem(serverId, item.id)
                      message.success('已彻底删除')
                      void loadTrash()
                    }}
                  >
                    <Button size="small" type="link" danger>
                      彻底删除
                    </Button>
                  </Popconfirm>
                </Space>
              ),
            },
          ]}
        />
      </Drawer>

      <FileEditor
        serverId={serverId}
        path={editing}
        onClose={(saved) => {
          setEditing(null)
          if (saved) void load(path)
        }}
      />

      <ChmodModal
        file={chmodTarget}
        onClose={() => setChmodTarget(null)}
        onSave={async (mode, recursive) => {
          if (!chmodTarget) return
          await run(() => api.chmod(serverId, chmodTarget.path, mode, recursive), '权限已更新')
        }}
      />

      <DangerConfirmModal
        open={permDeleteTargets !== null}
        title={`确认彻底永久删除 ${permDeleteTargets?.length ?? 0} 项文件/目录？`}
        impact="跳过回收站直接永久删除，目录会连同其中全部内容一起移除且不可恢复。"
        diffSummary={permDeleteTargets?.join('\n')}
        okText="彻底删除"
        onCancel={() => setPermDeleteTargets(null)}
        onConfirm={async () => {
          if (!permDeleteTargets) return
          await run(() => api.remove(serverId, permDeleteTargets), '已彻底删除')
          setPermDeleteTargets(null)
        }}
      />

      <DangerConfirmModal
        open={emptyTrashConfirm}
        title={`确认清空回收站（共 ${trashItems.length} 项，${formatBytes(trashTotalBytes)}）？`}
        impact="清空后回收站内所有文件与目录将被永久销毁，无法再恢复。"
        okText="确认清空"
        onCancel={() => setEmptyTrashConfirm(false)}
        onConfirm={async () => {
          const res = await wave2Api.emptyTrash(serverId, false)
          message.success(`已清空 ${res.removed_count} 项，释放 ${formatBytes(res.freed_bytes)}`)
          setEmptyTrashConfirm(false)
          void loadTrash()
        }}
      />

      <Modal
        open={distOpen}
        title="跨主机文件分发与 SHA-256 完整性校验"
        width={680}
        onCancel={() => setDistOpen(false)}
        onOk={async () => {
          const lease = actions.begin()
    const v = await distForm.validateFields()
    if (!lease.current()) return
          setDistBusy(true)
          try {
            const res = await wave5Api.distributeFiles({
              target_server_ids: v.target_server_ids,
              destination_path: v.destination_path,
              source_server_id: v.source_path?.trim() ? serverId : undefined,
              source_path: v.source_path?.trim() || undefined,
              content: !v.source_path?.trim() ? v.content : undefined,
              mode: v.mode || '0644',
              overwrite: Boolean(v.overwrite),
            })
            setDistResult(res)
            message.success(`分发完成：${res.succeeded}/${res.total} 成功${res.all_verified ? ' · SHA-256 全部通过' : ''}`)
          } catch (e) {
            message.error((e as Error).message)
          } finally {
            setDistBusy(false)
          }
        }}
        confirmLoading={distBusy}
        okText="开始分发"
        destroyOnHidden
      >
        <Flex vertical gap={12}>
          <Form form={distForm} layout="vertical">
            <Form.Item name="target_server_ids" label="目标主机（多选）" rules={[{ required: true, message: '请选择至少一台目标主机' }]}>
              <Select mode="multiple" options={distServers.map((s) => ({ value: s.id, label: s.name }))} />
            </Form.Item>
            <Form.Item name="source_path" label="本机源文件路径（留空则使用下方文本内容）">
              <Input className="oh-mono" placeholder="/etc/nginx/conf.d/common.conf" />
            </Form.Item>
            <Form.Item name="content" label="直接下发文本内容（当源文件路径为空时生效）">
              <Input.TextArea rows={3} className="oh-mono" placeholder="输入文件内容…" />
            </Form.Item>
            <Flex gap={12}>
              <Form.Item name="destination_path" label="目标主机落盘路径" style={{ flex: 2 }} rules={[{ required: true }]}>
                <Input className="oh-mono" />
              </Form.Item>
              <Form.Item name="mode" label="文件权限" style={{ flex: 1 }}>
                <Input className="oh-mono" placeholder="0644" />
              </Form.Item>
            </Flex>
            <Form.Item name="overwrite" valuePropName="checked" style={{ marginBottom: 0 }}>
              <Checkbox>允许覆盖目标路径同名文件</Checkbox>
            </Form.Item>
          </Form>
          {distResult && (
            <Table
              rowKey="host"
              size="small"
              pagination={false}
              dataSource={distResult.results}
              columns={[
                { title: '目标主机', dataIndex: 'host', render: (h: string) => distServers.find((s) => s.id === h)?.name ?? h },
                {
                  title: '校验结果',
                  key: 'st',
                  render: (_, r) => (
                    <StatusPill
                      tone={!r.error && r.value?.verified ? 'ok' : 'err'}
                      label={!r.error && r.value?.verified ? 'SHA-256 ✓' : r.error || r.value?.error || '失败'}
                    />
                  ),
                },
                { title: '写入路径', key: 'p', render: (_, r) => <span className="oh-mono" style={{ fontSize: 11.5 }}>{r.value?.path || '—'}</span> },
              ]}
            />
          )}
        </Flex>
      </Modal>
    </Flex>
  )
}
