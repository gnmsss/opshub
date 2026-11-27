import type { Server, ServerWebEnv } from './api'
export function effectiveServerId(scope: string | undefined, local: string | undefined): string | undefined
export function scopeContains(scope: string, id: string): boolean
export function serverIdFromPath(path: string): string | null
export function hostScopeLocation(path: string, search: string, scope: string): string | null
export function scopedWebEnvs(envs: ServerWebEnv[], servers: Server[], scope: string): ServerWebEnv[]
export interface RequestLease { signal: AbortSignal; current(): boolean }
export interface RequestScope { open(): void; close(): void; cancel(): void; begin(): RequestLease }
export function createRequestScope(): RequestScope
