import type { WebDetection, WebEnv } from './api'
export function detectionState(raw?: WebDetection | null): { dockerReady: boolean; nativeReady: boolean; nativeText: string; configText: string; dockerText: string }
export function readWebEnvironment(id: string, signal?: AbortSignal, fetcher?: typeof fetch, timeoutMs?: number): Promise<{ server_id?: string; env: WebEnv | null; detect?: WebDetection; control_status?: 'ready' | 'not_ready' | 'ssh_pending' }>
