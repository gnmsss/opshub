import type { Site, SiteInput } from './api'
type EditToken = { readonly draft: number }
export function buildSiteEditPayload(site: Site, formValues: SiteInput): SiteInput
export function matchesSiteEditBaseline(original: Site | null, current: Site | null): boolean
export function sameSiteEditPayload(a: SiteInput, b: SiteInput): boolean
export function redactedSiteEditChanges(original: Site, payload: SiteInput): string[]
export function createSiteEditGuard(): {
  reset(open: boolean, site: Site | null): void
  checkBaseline(current: Site | null): boolean
  changed(): void
  begin(): EditToken | null
  current(token: EditToken): boolean
  finish(token: EditToken): boolean
}
