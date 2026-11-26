import { theme, type ThemeConfig } from 'antd'

export type ResolvedThemeMode = 'dark' | 'light'

export function buildOpsHubTheme(mode: ResolvedThemeMode): ThemeConfig {
  const isDark = mode === 'dark'
  return {
    algorithm: isDark ? theme.darkAlgorithm : theme.defaultAlgorithm,
    token: {
      colorPrimary: isDark ? '#3B82F6' : '#2563EB',
      colorSuccess: isDark ? '#34D399' : '#10B981',
      colorWarning: isDark ? '#FBBF24' : '#D97706',
      colorError: isDark ? '#F87171' : '#DC2626',
      colorInfo: isDark ? '#22D3EE' : '#0891B2',
      colorBgBase: isDark ? '#090D16' : '#F4F6FA',
      colorBgContainer: isDark ? '#0F1624' : '#FFFFFF',
      colorBgElevated: isDark ? '#141D2E' : '#FFFFFF',
      colorBorder: isDark ? '#1E293B' : '#E2E8F0',
      colorBorderSecondary: isDark ? '#192234' : '#EEF2F7',
      colorText: isDark ? '#F1F5F9' : '#0F172A',
      colorTextSecondary: isDark ? '#CBD5E1' : '#475569',
      colorTextTertiary: isDark ? '#94A3B8' : '#64748B',
      borderRadius: 8,
      borderRadiusLG: 12,
      fontSize: 13,
      fontFamily: '"Inter", -apple-system, BlinkMacSystemFont, "PingFang SC", "Microsoft YaHei", sans-serif',
      fontFamilyCode: '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, monospace',
    },
    components: {
      Button: {
        colorPrimary: '#2563EB',
        colorPrimaryHover: '#1D4ED8',
        colorPrimaryActive: isDark ? '#1D4ED8' : '#1E40AF',
      },
      Layout: {
        siderBg: isDark ? '#070B14' : '#0C1322',
        headerBg: isDark ? '#0F1624' : '#FFFFFF',
        bodyBg: isDark ? '#090D16' : '#F4F6FA',
        headerHeight: 52,
      },
      Card: {
        paddingLG: 16,
        headerHeight: 44,
      },
      Table: {
        cellPaddingBlock: 10,
        cellPaddingInline: 12,
        headerBg: isDark ? '#141D2E' : '#F8FAFC',
        headerSplitColor: 'transparent',
      },
      Tabs: {
        itemSelectedColor: isDark ? '#60A5FA' : '#2563EB',
        inkBarColor: isDark ? '#3B82F6' : '#2563EB',
        horizontalMargin: '0 0 14px 0',
      },
      Segmented: {
        trackBg: isDark ? '#141D2E' : '#EEF2F7',
        itemSelectedBg: isDark ? '#1E293B' : '#FFFFFF',
      },
    },
  }
}

export function readCssVar(name: string, fallback = ''): string {
  if (typeof window === 'undefined') return fallback
  const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim()
  return v || fallback
}

export function getChartPalette() {
  return {
    brand: readCssVar('--oh-brand', '#3B82F6'),
    brandSoft: readCssVar('--oh-brand-soft', 'rgba(59, 130, 246, 0.18)'),
    telemetry: readCssVar('--oh-telemetry', '#22D3EE'),
    ok: readCssVar('--oh-ok', '#34D399'),
    warn: readCssVar('--oh-warn', '#FBBF24'),
    err: readCssVar('--oh-err', '#F87171'),
    ee: readCssVar('--oh-ee', '#A78BFA'),
    textPrimary: readCssVar('--oh-text-primary', '#F1F5F9'),
    textSecondary: readCssVar('--oh-text-secondary', '#CBD5E1'),
    textMuted: readCssVar('--oh-text-muted', '#94A3B8'),
    border: readCssVar('--oh-border', '#1E293B'),
    surface: readCssVar('--oh-bg-surface', '#0F1624'),
    subtle: readCssVar('--oh-bg-subtle', '#141D2E'),
  }
}

export function getTerminalTheme(mode: ResolvedThemeMode) {
  const isDark = mode === 'dark'
  return {
    background: readCssVar('--oh-code-bg', isDark ? '#060A13' : '#0B1120'),
    foreground: readCssVar('--oh-code-fg', '#E2E8F0'),
    cursor: readCssVar('--oh-brand', '#3B82F6'),
    selectionBackground: isDark ? 'rgba(59, 130, 246, 0.32)' : 'rgba(37, 99, 235, 0.28)',
  }
}
