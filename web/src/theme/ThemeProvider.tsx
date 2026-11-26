import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useState, type ReactNode } from 'react'
import { App as AntApp, ConfigProvider } from 'antd'
import zhCN from 'antd/locale/zh_CN'

import { buildOpsHubTheme, type ResolvedThemeMode } from './tokens'
import './variables.css'

export type ThemePreference = 'dark' | 'light' | 'system'

export const THEME_STORAGE_KEY = 'opshub.theme'

interface ThemeContextValue {
  preference: ThemePreference
  resolved: ResolvedThemeMode
  setPreference: (next: ThemePreference) => void
  applyDefaultPreference: (next: ThemePreference) => void
  toggleQuick: () => void
}

const ThemeContext = createContext<ThemeContextValue | null>(null)

function readStoredPreference(): ThemePreference | null {
  try {
    const raw = localStorage.getItem(THEME_STORAGE_KEY)
    if (raw === 'dark' || raw === 'light' || raw === 'system') return raw
  } catch {
    /* ignore storage failures */
  }
  return null
}

function getSystemMode(): ResolvedThemeMode {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return 'dark'
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
}

export function resolveThemeMode(preference: ThemePreference, systemMode: ResolvedThemeMode): ResolvedThemeMode {
  return preference === 'system' ? systemMode : preference
}

export function syncDocumentTheme(mode: ResolvedThemeMode): void {
  if (typeof document !== 'undefined' && document.documentElement) {
    document.documentElement.dataset.theme = mode
  }
}

export function OpsHubThemeProvider({ children }: { children: ReactNode }) {
  const [preference, setPreferenceState] = useState<ThemePreference>(() => readStoredPreference() ?? 'dark')
  const [systemMode, setSystemMode] = useState<ResolvedThemeMode>(getSystemMode)

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    const onChange = (e: MediaQueryListEvent) => setSystemMode(e.matches ? 'dark' : 'light')
    mq.addEventListener('change', onChange)
    return () => mq.removeEventListener('change', onChange)
  }, [])

  const resolved: ResolvedThemeMode = resolveThemeMode(preference, systemMode)

  // Synchronously commit data-theme before any child useEffect reads getComputedStyle().
  useLayoutEffect(() => {
    syncDocumentTheme(resolved)
  }, [resolved])

  const setPreference = useCallback((next: ThemePreference) => {
    syncDocumentTheme(resolveThemeMode(next, getSystemMode()))
    setPreferenceState(next)
    try {
      localStorage.setItem(THEME_STORAGE_KEY, next)
    } catch {
      /* ignore */
    }
  }, [])

  // Apply server-provided default theme in memory only, without persisting to localStorage.
  const applyDefaultPreference = useCallback((next: ThemePreference) => {
    if (readStoredPreference() !== null) return
    syncDocumentTheme(resolveThemeMode(next, getSystemMode()))
    setPreferenceState(next)
  }, [])

  const toggleQuick = useCallback(() => {
    setPreference(resolved === 'dark' ? 'light' : 'dark')
  }, [resolved, setPreference])

  const antdTheme = useMemo(() => buildOpsHubTheme(resolved), [resolved])

  const value = useMemo(
    () => ({ preference, resolved, setPreference, applyDefaultPreference, toggleQuick }),
    [preference, resolved, setPreference, applyDefaultPreference, toggleQuick],
  )

  return (
    <ThemeContext.Provider value={value}>
      <ConfigProvider locale={zhCN} theme={antdTheme}>
        <AntApp>{children}</AntApp>
      </ConfigProvider>
    </ThemeContext.Provider>
  )
}

export function useOpsHubTheme() {
  const ctx = useContext(ThemeContext)
  if (!ctx) throw new Error('useOpsHubTheme must be used within OpsHubThemeProvider')
  return ctx
}
