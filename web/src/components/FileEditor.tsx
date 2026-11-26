import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { App, Button, Flex, Modal, Segmented, Spin, Switch, Tooltip, Typography } from 'antd'
import { SearchOutlined } from '@ant-design/icons'
import { defaultKeymap, history, historyKeymap, indentWithTab } from '@codemirror/commands'
import { bracketMatching, HighlightStyle, StreamLanguage, syntaxHighlighting } from '@codemirror/language'
import { highlightSelectionMatches, openSearchPanel, search, searchKeymap } from '@codemirror/search'
import { Compartment, EditorState, type Extension } from '@codemirror/state'
import {
  drawSelection,
  EditorView,
  highlightActiveLine,
  highlightActiveLineGutter,
  keymap,
  lineNumbers,
} from '@codemirror/view'
import { tags as t } from '@lezer/highlight'

import { api, formatBytes, type FileEntry } from '../api'
import { computeLineDiff, summarizeLineDiff } from '../lineDiff.mjs'
import { useOpsHubTheme } from '../theme/ThemeProvider'
import IncidentBanner from './common/IncidentBanner'
import StatusPill from './common/StatusPill'

interface Props {
  serverId: string
  path: string | null
  onClose: (saved: boolean) => void
}

interface DetectedLanguage {
  label: string
  load: () => Promise<Extension>
}

function detectLanguage(filePath: string | null): DetectedLanguage {
  if (!filePath) return { label: 'Plain Text', load: async () => [] }
  const lower = filePath.toLowerCase()
  const base = lower.split('/').pop() ?? ''
  const ext = base.includes('.') ? base.slice(base.lastIndexOf('.') + 1) : ''

  if (
    lower.includes('/nginx/') ||
    base === 'nginx.conf' ||
    ext === 'conf' ||
    ext === 'vhost'
  ) {
    return {
      label: 'Nginx',
      load: async () => {
        const { nginx } = await import('@codemirror/legacy-modes/mode/nginx')
        return StreamLanguage.define(nginx)
      },
    }
  }
  if (ext === 'yml' || ext === 'yaml') {
    return { label: 'YAML', load: async () => (await import('@codemirror/lang-yaml')).yaml() }
  }
  if (ext === 'json' || ext === 'jsonc') {
    return { label: 'JSON', load: async () => (await import('@codemirror/lang-json')).json() }
  }
  if (ext === 'php' || ext === 'phtml') {
    return { label: 'PHP', load: async () => (await import('@codemirror/lang-php')).php() }
  }
  if (ext === 'ts' || ext === 'mts' || ext === 'cts') {
    return {
      label: 'TypeScript',
      load: async () => (await import('@codemirror/lang-javascript')).javascript({ typescript: true }),
    }
  }
  if (ext === 'tsx') {
    return {
      label: 'TSX',
      load: async () => (await import('@codemirror/lang-javascript')).javascript({ typescript: true, jsx: true }),
    }
  }
  if (ext === 'jsx') {
    return {
      label: 'JSX',
      load: async () => (await import('@codemirror/lang-javascript')).javascript({ jsx: true }),
    }
  }
  if (ext === 'js' || ext === 'mjs' || ext === 'cjs') {
    return { label: 'JavaScript', load: async () => (await import('@codemirror/lang-javascript')).javascript() }
  }
  if (ext === 'py' || ext === 'pyw') {
    return { label: 'Python', load: async () => (await import('@codemirror/lang-python')).python() }
  }
  if (
    ext === 'sh' ||
    ext === 'bash' ||
    ext === 'zsh' ||
    base === '.bashrc' ||
    base === '.zshrc' ||
    base === '.profile' ||
    base === '.env' ||
    base.startsWith('.env.')
  ) {
    return {
      label: 'Shell',
      load: async () => {
        const { shell } = await import('@codemirror/legacy-modes/mode/shell')
        return StreamLanguage.define(shell)
      },
    }
  }
  if (ext === 'sql') {
    return { label: 'SQL', load: async () => (await import('@codemirror/lang-sql')).sql() }
  }
  if (ext === 'css' || ext === 'scss' || ext === 'less') {
    return { label: 'CSS', load: async () => (await import('@codemirror/lang-css')).css() }
  }
  if (ext === 'html' || ext === 'htm' || ext === 'vue' || ext === 'svg' || ext === 'xml') {
    return { label: 'HTML', load: async () => (await import('@codemirror/lang-html')).html() }
  }
  if (ext === 'toml') {
    return {
      label: 'TOML',
      load: async () => {
        const { toml } = await import('@codemirror/legacy-modes/mode/toml')
        return StreamLanguage.define(toml)
      },
    }
  }
  if (base === 'dockerfile' || ext === 'dockerfile') {
    return {
      label: 'Dockerfile',
      load: async () => {
        const { dockerFile } = await import('@codemirror/legacy-modes/mode/dockerfile')
        return StreamLanguage.define(dockerFile)
      },
    }
  }
  if (ext === 'ini' || ext === 'cfg' || ext === 'properties' || ext === 'service' || ext === 'timer' || ext === 'socket') {
    return {
      label: 'INI / Systemd',
      load: async () => {
        const { properties } = await import('@codemirror/legacy-modes/mode/properties')
        return StreamLanguage.define(properties)
      },
    }
  }
  return { label: 'Plain Text', load: async () => [] }
}

const opsHubHighlightStyle = HighlightStyle.define([
  { tag: [t.keyword, t.controlKeyword, t.moduleKeyword, t.definitionKeyword], color: 'var(--oh-syn-keyword)', fontWeight: '600' },
  { tag: [t.string, t.special(t.string), t.regexp], color: 'var(--oh-syn-string)' },
  { tag: [t.number, t.bool, t.null, t.atom], color: 'var(--oh-syn-number)' },
  { tag: [t.comment, t.lineComment, t.blockComment], color: 'var(--oh-syn-comment)', fontStyle: 'italic' },
  { tag: [t.variableName, t.function(t.variableName)], color: 'var(--oh-syn-variable)' },
  { tag: [t.propertyName, t.attributeName], color: 'var(--oh-syn-property)' },
  { tag: [t.typeName, t.className, t.namespace], color: 'var(--oh-syn-type)' },
  { tag: [t.operator, t.punctuation], color: 'var(--oh-syn-operator)' },
  { tag: [t.tagName], color: 'var(--oh-syn-tag)' },
  { tag: [t.meta, t.processingInstruction], color: 'var(--oh-syn-meta)' },
])

const opsHubEditorTheme = EditorView.theme(
  {
    '&': {
      height: '100%',
      backgroundColor: 'var(--oh-code-bg)',
      color: 'var(--oh-code-text)',
    },
    '.cm-scroller': {
      overflow: 'auto',
      fontFamily: '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
    },
    '.cm-content': {
      caretColor: 'var(--oh-brand)',
      padding: '10px 0',
    },
    '.cm-cursor, .cm-dropCursor': {
      borderLeftColor: 'var(--oh-brand)',
    },
    '&.cm-focused > .cm-scroller > .cm-selectionLayer .cm-selectionBackground, .cm-selectionBackground, .cm-content ::selection': {
      backgroundColor: 'var(--oh-code-selection)',
    },
    '.cm-selectionMatch': {
      backgroundColor: 'var(--oh-brand-soft)',
    },
    '.cm-searchMatch': {
      backgroundColor: 'var(--oh-warn-soft)',
      outline: '1px solid var(--oh-warn)',
    },
    '.cm-searchMatch.cm-searchMatch-selected': {
      backgroundColor: 'var(--oh-brand-soft)',
      outline: '1px solid var(--oh-brand)',
    },
  },
  { dark: true },
)

/** CodeMirror 6 editor with dynamic language highlighting, Cmd/Ctrl+F search & replace, word wrap, and Myers line diff. */
export default function FileEditor({ serverId, path, onClose }: Props) {
  const { message, modal } = App.useApp()
  const { resolved } = useOpsHubTheme()
  const [info, setInfo] = useState<FileEntry | null>(null)
  const [original, setOriginal] = useState('')
  const [content, setContent] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [saved, setSaved] = useState(false)
  const [mode, setMode] = useState<'edit' | 'diff'>('edit')
  const [wordWrap, setWordWrap] = useState(false)
  const [loadSeq, setLoadSeq] = useState(0)

  const hostRef = useRef<HTMLDivElement>(null)
  const viewRef = useRef<EditorView | null>(null)
  const langCompRef = useRef(new Compartment())
  const wrapCompRef = useRef(new Compartment())
  const saveRef = useRef<() => Promise<void>>(async () => {})
  const contentRef = useRef(content)
  contentRef.current = content

  const detectedLang = useMemo(() => detectLanguage(path), [path])

  useEffect(() => {
    if (!path) return
    setInfo(null)
    setError(null)
    setSaved(false)
    setMode('edit')
    api
      .readFile(serverId, path)
      .then((r) => {
        setInfo(r.info)
        setOriginal(r.content)
        setContent(r.content)
        contentRef.current = r.content
        setLoadSeq((n) => n + 1)
      })
      .catch((e: Error) => setError(e.message))
  }, [serverId, path])

  const loaded = info !== null

  const dirty = content !== original
  const lineCount = useMemo(() => content.split('\n').length, [content])
  const diffRows = useMemo(() => (mode === 'diff' ? computeLineDiff(original, content) : []), [mode, original, content])
  const diffStats = useMemo(() => summarizeLineDiff(diffRows), [diffRows])

  const save = useCallback(async () => {
    if (!path || contentRef.current === original) return
    setSaving(true)
    try {
      const nextContent = contentRef.current
      const fi = await api.writeFile(serverId, path, nextContent)
      setInfo(fi)
      setOriginal(nextContent)
      setSaved(true)
      message.success('文件已保存')
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setSaving(false)
    }
  }, [message, original, path, serverId])

  saveRef.current = save

  // Mount CodeMirror 6 when in edit mode and a file load finishes.
  // Intentionally depends on `loaded` & `loadSeq` (not `info`) so saving metadata updates
  // never remount the editor or discard cursor position / undo history.
  useEffect(() => {
    if (mode !== 'edit' || !loaded || error || !hostRef.current) return
    let cancelled = false
    const langComp = langCompRef.current
    const wrapComp = wrapCompRef.current

    const state = EditorState.create({
      doc: contentRef.current,
      extensions: [
        lineNumbers(),
        highlightActiveLineGutter(),
        highlightActiveLine(),
        history(),
        drawSelection(),
        bracketMatching(),
        highlightSelectionMatches(),
        search({ top: true }),
        syntaxHighlighting(opsHubHighlightStyle),
        opsHubEditorTheme,
        langComp.of([]),
        wrapComp.of(wordWrap ? EditorView.lineWrapping : []),
        keymap.of([
          {
            key: 'Mod-s',
            preventDefault: true,
            run: () => {
              void saveRef.current()
              return true
            },
          },
          ...searchKeymap,
          ...defaultKeymap,
          ...historyKeymap,
          indentWithTab,
        ]),
        EditorView.updateListener.of((update) => {
          if (update.docChanged) {
            setContent(update.state.doc.toString())
          }
        }),
      ],
    })

    const view = new EditorView({ state, parent: hostRef.current })
    viewRef.current = view
    view.focus()

    void detectedLang
      .load()
      .then((ext) => {
        if (!cancelled && viewRef.current === view) {
          view.dispatch({ effects: langComp.reconfigure(ext) })
        }
      })
      .catch(() => {
        /* fallback to plain text */
      })

    return () => {
      cancelled = true
      view.destroy()
      if (viewRef.current === view) viewRef.current = null
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mode, loaded, loadSeq, error, detectedLang])

  // Dynamically toggle word wrap without remounting the editor.
  useEffect(() => {
    const view = viewRef.current
    if (!view) return
    view.dispatch({
      effects: wrapCompRef.current.reconfigure(wordWrap ? EditorView.lineWrapping : []),
    })
  }, [wordWrap])

  // Request a clean layout measurement when global dark/light theme flips.
  useEffect(() => {
    viewRef.current?.requestMeasure()
  }, [resolved])

  const close = () => {
    if (!dirty) return onClose(saved)
    modal.confirm({
      title: '有未保存的修改',
      content: '关闭后修改将丢失，确定放弃更改吗？',
      okText: '放弃修改',
      okButtonProps: { danger: true },
      onOk: () => onClose(saved),
    })
  }

  const triggerFind = () => {
    if (viewRef.current) {
      viewRef.current.focus()
      openSearchPanel(viewRef.current)
    }
  }

  return (
    <Modal
      open={path !== null}
      onCancel={close}
      width="90vw"
      style={{ top: 24, maxWidth: 1280 }}
      maskClosable={false}
      keyboard={false}
      destroyOnHidden
      title={
        <Flex gap={10} align="center" wrap="wrap">
          <span className="oh-mono" style={{ fontSize: 13.5 }}>
            {path}
          </span>
          <StatusPill tone="brand" dot={false} label={detectedLang.label} />
          {dirty ? <StatusPill tone="warn" label="未保存" /> : <StatusPill tone="ok" label="已同步" />}
        </Flex>
      }
      footer={
        <Flex justify="space-between" align="center" wrap="wrap" gap={8}>
          <Typography.Text className="oh-mono oh-tabular" style={{ fontSize: 11.5, color: 'var(--oh-text-muted)' }}>
            {info && `${formatBytes(info.size)} · ${info.mode_string} · ${info.owner}:${info.group} · ${lineCount} 行`}
            {' · ⌘/Ctrl+S 保存 · ⌘/Ctrl+F 查找替换'}
          </Typography.Text>
          <Flex gap={8}>
            <Button onClick={close}>关闭</Button>
            <Button type="primary" loading={saving} disabled={!dirty} onClick={() => void save()}>
              保存更改
            </Button>
          </Flex>
        </Flex>
      }
    >
      {error ? (
        <IncidentBanner severity="error" title={error} dismissible={false} />
      ) : !info ? (
        <Flex justify="center" style={{ padding: 48 }}>
          <Spin />
        </Flex>
      ) : (
        <Flex vertical gap={10}>
          <Flex justify="space-between" align="center" wrap="wrap" gap={8}>
            <Flex align="center" gap={10} wrap="wrap">
              <Segmented
                size="small"
                value={mode}
                onChange={(v) => setMode(v as 'edit' | 'diff')}
                options={[
                  { value: 'edit', label: '代码编辑' },
                  { value: 'diff', label: `变更 Diff${dirty ? ' ●' : ''}` },
                ]}
              />
              {mode === 'diff' && dirty && (
                <Flex gap={6} align="center" className="oh-mono oh-tabular" style={{ fontSize: 11.5 }}>
                  <span style={{ color: 'var(--oh-ok)', fontWeight: 700 }}>+{diffStats.added}</span>
                  <span style={{ color: 'var(--oh-err)', fontWeight: 700 }}>-{diffStats.removed}</span>
                </Flex>
              )}
            </Flex>
            {mode === 'edit' && (
              <Flex align="center" gap={10} wrap="wrap">
                <Flex align="center" gap={6}>
                  <span style={{ fontSize: 12, color: 'var(--oh-text-muted)' }}>自动换行</span>
                  <Switch size="small" checked={wordWrap} onChange={setWordWrap} />
                </Flex>
                <Tooltip title="打开查找与替换面板 (⌘/Ctrl+F)">
                  <Button size="small" icon={<SearchOutlined />} onClick={triggerFind}>
                    查找 / 替换
                  </Button>
                </Tooltip>
              </Flex>
            )}
          </Flex>

          {mode === 'edit' ? (
            <div
              className="oh-code-surface oh-cm-host"
              style={{
                height: 'clamp(340px, 68dvh, 760px)',
                borderColor: 'var(--oh-code-border)',
              }}
            >
              <div ref={hostRef} style={{ height: '100%', width: '100%' }} />
            </div>
          ) : (
            <div
              className="oh-code-surface"
              style={{
                height: 'clamp(340px, 68dvh, 760px)',
                overflow: 'auto',
                padding: '8px 0',
                borderColor: 'var(--oh-code-border)',
              }}
            >
              {!dirty ? (
                <div style={{ padding: '12px 16px', color: 'var(--oh-code-muted)' }}>当前无未保存修改</div>
              ) : (
                diffRows.map((row, idx) => (
                  <div
                    key={idx}
                    style={{
                      display: 'grid',
                      gridTemplateColumns: '48px 48px 18px 1fr',
                      padding: '1px 12px 1px 8px',
                      whiteSpace: 'pre-wrap',
                      wordBreak: 'break-word',
                      background:
                        row.kind === 'add'
                          ? 'var(--oh-code-add-bg)'
                          : row.kind === 'del'
                            ? 'var(--oh-code-del-bg)'
                            : 'transparent',
                      color:
                        row.kind === 'add'
                          ? 'var(--oh-code-add)'
                          : row.kind === 'del'
                            ? 'var(--oh-code-del)'
                            : 'var(--oh-code-text)',
                    }}
                  >
                    <span
                      className="oh-mono oh-tabular"
                      style={{
                        color: 'var(--oh-code-muted)',
                        textAlign: 'right',
                        paddingRight: 8,
                        userSelect: 'none',
                        borderRight: '1px solid var(--oh-code-border)',
                      }}
                    >
                      {row.oldLine ?? ''}
                    </span>
                    <span
                      className="oh-mono oh-tabular"
                      style={{
                        color: 'var(--oh-code-muted)',
                        textAlign: 'right',
                        paddingRight: 8,
                        userSelect: 'none',
                        borderRight: '1px solid var(--oh-code-border)',
                      }}
                    >
                      {row.newLine ?? ''}
                    </span>
                    <span style={{ textAlign: 'center', userSelect: 'none', fontWeight: 700 }}>
                      {row.kind === 'add' ? '+' : row.kind === 'del' ? '-' : ' '}
                    </span>
                    <span>{row.line}</span>
                  </div>
                ))
              )}
            </div>
          )}
        </Flex>
      )}
    </Modal>
  )
}
