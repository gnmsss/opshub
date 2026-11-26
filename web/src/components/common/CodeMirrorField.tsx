import { useEffect, useRef } from 'react'
import { defaultKeymap, history, historyKeymap, indentWithTab } from '@codemirror/commands'
import { bracketMatching, HighlightStyle, StreamLanguage, syntaxHighlighting } from '@codemirror/language'
import { Compartment, EditorState, type Extension } from '@codemirror/state'
import {
  drawSelection,
  EditorView,
  highlightActiveLine,
  highlightActiveLineGutter,
  keymap,
  lineNumbers,
  placeholder as cmPlaceholder,
} from '@codemirror/view'
import { tags as t } from '@lezer/highlight'

import { useOpsHubTheme } from '../../theme/ThemeProvider'

export type CodeMirrorLang = 'yaml' | 'shell' | 'nginx' | 'properties' | 'sql' | 'css' | 'plain'

const fieldHighlightStyle = HighlightStyle.define([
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

const fieldTheme = EditorView.theme(
  {
    '&': {
      height: '100%',
      backgroundColor: 'var(--oh-code-bg)',
      color: 'var(--oh-code-text)',
      fontSize: '12.5px',
    },
    '.cm-scroller': {
      overflow: 'auto',
      fontFamily: '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
    },
    '.cm-content': {
      caretColor: 'var(--oh-brand)',
      padding: '8px 0',
    },
    '.cm-cursor, .cm-dropCursor': {
      borderLeftColor: 'var(--oh-brand)',
    },
    '&.cm-focused': {
      outline: 'none',
    },
    '&.cm-focused > .cm-scroller > .cm-selectionLayer .cm-selectionBackground, .cm-selectionBackground': {
      backgroundColor: 'var(--oh-code-selection)',
    },
  },
  { dark: true },
)

async function loadLangExtension(lang: CodeMirrorLang): Promise<Extension> {
  if (lang === 'yaml') return (await import('@codemirror/lang-yaml')).yaml()
  if (lang === 'sql') return (await import('@codemirror/lang-sql')).sql()
  if (lang === 'css') return (await import('@codemirror/lang-css')).css()
  if (lang === 'shell') {
    const { shell } = await import('@codemirror/legacy-modes/mode/shell')
    return StreamLanguage.define(shell)
  }
  if (lang === 'nginx') {
    const { nginx } = await import('@codemirror/legacy-modes/mode/nginx')
    return StreamLanguage.define(nginx)
  }
  if (lang === 'properties') {
    const { properties } = await import('@codemirror/legacy-modes/mode/properties')
    return StreamLanguage.define(properties)
  }
  return []
}

export interface CodeMirrorFieldProps {
  value?: string
  onChange?: (val: string) => void
  language?: CodeMirrorLang
  height?: number | string
  placeholder?: string
  readOnly?: boolean
  wordWrap?: boolean
}

export default function CodeMirrorField({
  value = '',
  onChange,
  language = 'plain',
  height = 220,
  placeholder,
  readOnly = false,
  wordWrap = false,
}: CodeMirrorFieldProps) {
  const { resolved } = useOpsHubTheme()
  const hostRef = useRef<HTMLDivElement>(null)
  const viewRef = useRef<EditorView | null>(null)
  const langCompRef = useRef(new Compartment())
  const roCompRef = useRef(new Compartment())
  const wrapCompRef = useRef(new Compartment())
  const onChangeRef = useRef(onChange)
  onChangeRef.current = onChange
  const internalDocRef = useRef(value)

  useEffect(() => {
    if (!hostRef.current) return
    let cancelled = false
    const langComp = langCompRef.current
    const roComp = roCompRef.current
    const wrapComp = wrapCompRef.current

    const state = EditorState.create({
      doc: value,
      extensions: [
        lineNumbers(),
        highlightActiveLineGutter(),
        highlightActiveLine(),
        history(),
        drawSelection(),
        bracketMatching(),
        syntaxHighlighting(fieldHighlightStyle),
        fieldTheme,
        placeholder ? cmPlaceholder(placeholder) : [],
        langComp.of([]),
        roComp.of(EditorState.readOnly.of(readOnly)),
        wrapComp.of(wordWrap ? EditorView.lineWrapping : []),
        keymap.of([...defaultKeymap, ...historyKeymap, indentWithTab]),
        EditorView.updateListener.of((update) => {
          if (update.docChanged) {
            const next = update.state.doc.toString()
            internalDocRef.current = next
            onChangeRef.current?.(next)
          }
        }),
      ],
    })

    const view = new EditorView({ state, parent: hostRef.current })
    viewRef.current = view
    internalDocRef.current = value

    void loadLangExtension(language)
      .then((ext) => {
        if (!cancelled && viewRef.current === view) {
          view.dispatch({ effects: langComp.reconfigure(ext) })
        }
      })
      .catch(() => {
        /* fallback to plain */
      })

    return () => {
      cancelled = true
      view.destroy()
      if (viewRef.current === view) viewRef.current = null
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [language])

  useEffect(() => {
    const view = viewRef.current
    if (!view) return
    if (value !== internalDocRef.current && value !== view.state.doc.toString()) {
      internalDocRef.current = value
      view.dispatch({
        changes: { from: 0, to: view.state.doc.length, insert: value },
      })
    }
  }, [value])

  useEffect(() => {
    viewRef.current?.dispatch({
      effects: roCompRef.current.reconfigure(EditorState.readOnly.of(readOnly)),
    })
  }, [readOnly])

  useEffect(() => {
    viewRef.current?.dispatch({
      effects: wrapCompRef.current.reconfigure(wordWrap ? EditorView.lineWrapping : []),
    })
  }, [wordWrap])

  useEffect(() => {
    viewRef.current?.requestMeasure()
  }, [resolved])

  return (
    <div
      className="oh-code-surface oh-cm-host"
      style={{
        height: typeof height === 'number' ? `${height}px` : height,
        border: '1px solid var(--oh-code-border)',
        borderRadius: 6,
        overflow: 'hidden',
      }}
    >
      <div ref={hostRef} style={{ height: '100%', width: '100%' }} />
    </div>
  )
}
