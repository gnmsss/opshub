import type { StreamEvent } from './api'
import type { NativeSetupPrepared } from './nativeSetupReservation.mjs'
export interface SetupDiagnostic { preflight_reason?: string; schema_version: 1; stage: 'control' | 'preflight' | 'mkdir' | 'common_config' | 'version' | 'validation' | 'save_environment' | 'list_sites' | 'reapply_site' | 'reapply_interrupted' | 'final_reload'; outcome: 'not_started' | 'needs_review'; directories: string; common_config: string; validation: string; environment_save: string; reapplication?: { total: number | null; attempted: number; acknowledged: number; failed_site_id: string; final_reload: 'not_attempted' | 'unknown' } }
export function validateSetupDiagnostic(value: unknown): SetupDiagnostic | null
export function setupDiagnosticText(value: unknown): string
export function createNativeSetupRun(id: string, body: unknown, fetcher?: typeof fetch, timeoutMs?: number, prepared?: NativeSetupPrepared): (on: (event: StreamEvent) => void) => Promise<void>
