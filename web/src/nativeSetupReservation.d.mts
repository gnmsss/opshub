import type { SetupDiagnostic } from './nativeSetup.mjs'
export interface NativeSetupConfig { nginx_bin?: string; nginx_conf_dir?: string; mode: 'native'; base_dir: string; http_port: number; https_port: number }
export interface NativeSetupAttempt { id: string; server_id: string; status: 'reserved'|'dispatching'|'not_started'|'completed'|'needs_review'|'unknown'; created_at: number; started_at: number; finished_at: number; config_sha256: string; previous_id: string; diagnostic: SetupDiagnostic|null }
export interface NativeSetupStatus { server_id: string; can_prepare: boolean; reason: 'ready'|'active'|'needs_review'|'unknown'|'audit_unconfirmed'|'unsupported'; latest: NativeSetupAttempt|null }
export interface NativeSetupPrepared { server_id: string; attempt_id: string; token: string; expires_at: number; config_sha256: string; previous_id: string; previous_status: ''|'not_started'|'completed'; config: NativeSetupConfig }
export function validateNativeAttempt(value: unknown, serverId: string): NativeSetupAttempt
export function validateNativeStatus(value: unknown, serverId: string): NativeSetupStatus
export function validateNativePrepared(value: unknown, serverId: string, config: NativeSetupConfig, now?: number): NativeSetupPrepared
export const nativeSetupApi: { status(id: string, signal?: AbortSignal, fetcher?: typeof fetch): Promise<NativeSetupStatus>; prepare(id: string, config: NativeSetupConfig, signal?: AbortSignal, fetcher?: typeof fetch): Promise<NativeSetupPrepared> }
