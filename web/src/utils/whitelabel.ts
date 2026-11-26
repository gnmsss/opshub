/**
 * Safe white-label helpers strictly enforcing RFC Section 3.5 XSS / URI guards:
 * - logo_svg: allowlist-sanitized SVG only (no <script>, <foreignObject>, <iframe>, <object>, <embed>, on*, javascript:/data:, external href)
 * - favicon_url: allow only https:// or root-relative /... paths
 */

const FORBIDDEN_SVG_TAGS = /<(script|foreignObject|iframe|object|embed|link|style|meta)\b[\s\S]*?(?:<\/\1>|\/?>)/gi
const FORBIDDEN_SVG_ATTRS = /\s+on[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi
const FORBIDDEN_HREF_ATTRS = /\s+(?:xlink:)?href\s*=\s*(?:"(?!(?:#[a-zA-Z0-9_-]+))[^"]*"|'(?!(?:#[a-zA-Z0-9_-]+))[^']*')/gi
const FORBIDDEN_URI_SCHEMES = /(?:javascript|vbscript|data):/gi

export function sanitizeLogoSvg(raw?: string | null): string | null {
  if (!raw || typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (!trimmed || trimmed.length > 65_536) return null
  if (!/^<svg[\s>]/i.test(trimmed) || !/<\/svg>\s*$/i.test(trimmed)) return null

  const cleaned = trimmed
    .replace(FORBIDDEN_SVG_TAGS, '')
    .replace(FORBIDDEN_SVG_ATTRS, '')
    .replace(FORBIDDEN_HREF_ATTRS, '')

  if (FORBIDDEN_URI_SCHEMES.test(cleaned)) return null
  if (/<(?:script|foreignObject|iframe|object|embed)\b/i.test(cleaned)) return null
  return cleaned
}

export function isSafeFaviconUrl(url?: string | null): boolean {
  if (!url || typeof url !== 'string') return false
  const trimmed = url.trim()
  if (!trimmed || trimmed.length > 1024) return false
  if (trimmed.startsWith('//')) return false
  return trimmed.startsWith('/') || trimmed.startsWith('https://')
}

export function isSafeRedirectUrl(url?: string | null): boolean {
  if (!url || typeof url !== 'string') return false
  const trimmed = url.trim()
  if (!trimmed || trimmed.length > 2048) return false
  if (trimmed.startsWith('//')) return false
  return trimmed.startsWith('/') || trimmed.startsWith('https://')
}

export function applyFaviconUrl(faviconUrl?: string | null): void {
  if (typeof document === 'undefined') return
  if (!isSafeFaviconUrl(faviconUrl)) return
  const href = faviconUrl!.trim()
  let link = document.querySelector<HTMLLinkElement>('link[rel="icon"]')
  if (!link) {
    link = document.createElement('link')
    link.rel = 'icon'
    document.head.appendChild(link)
  }
  if (link.getAttribute('href') !== href) {
    link.setAttribute('href', href)
  }
}

const WHITELABEL_STYLE_ID = 'oh-whitelabel-css'
const FORBIDDEN_CSS_PATTERNS = /<\s*\/?\s*style\b|<\s*script\b|@import\b|expression\s*\(|javascript\s*:|vbscript\s*:|behavior\s*:/i

export function sanitizeWhiteLabelCss(raw?: string | null): string {
  if (!raw || typeof raw !== 'string') return ''
  const trimmed = raw.trim()
  if (!trimmed || trimmed.length > 32_768) return ''
  if (FORBIDDEN_CSS_PATTERNS.test(trimmed)) return ''
  return trimmed
}

export function applyWhiteLabelCss(customCss?: string | null): void {
  if (typeof document === 'undefined') return
  const safe = sanitizeWhiteLabelCss(customCss)
  let styleEl = document.getElementById(WHITELABEL_STYLE_ID) as HTMLStyleElement | null
  if (!safe) {
    styleEl?.remove()
    return
  }
  if (!styleEl) {
    styleEl = document.createElement('style')
    styleEl.id = WHITELABEL_STYLE_ID
    document.head.appendChild(styleEl)
  }
  if (styleEl.textContent !== safe) {
    styleEl.textContent = safe
  }
}
