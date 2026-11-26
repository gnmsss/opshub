import type { MetricPoint, MetricRange, Server } from './api'
export type MetricState = 'valid'|'unavailable'|'unknown'|'stale'
export const metricStateLabels: Record<MetricState,string>
export function networkMetricValue(sample: unknown, options?: {history?:boolean;now?:number;staleAfterMs?:number|null}):{state:MetricState;rx:number|null;tx:number|null}
export function metricValue(sample: unknown, kind: 'cpu'|'memory'|'disk', options?: {history?:boolean;now?:number;staleAfterMs?:number|null}):{state:MetricState;percent:number|null;used:number|null;total:number|null}
export function readMetricHistory(id:string,range:MetricRange,signal?:AbortSignal,fetcher?:typeof fetch,timeoutMs?:number):Promise<{bucket:number;points:MetricPoint[]}>
export function readAgentMetricServers(signal?:AbortSignal,fetcher?:typeof fetch,timeoutMs?:number):Promise<Server[]>
