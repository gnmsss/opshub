export function visibleStreamResult<T extends { job: object }>(view: T | null, job: object | null): T | null
export function updateStreamResult<T extends { activation: symbol }>(view: T | null, activation: symbol, change: (view: T) => Partial<T>): T | null
export function updateStreamTarget<T>(runs: Record<string, T>, id: string, change: (value: T) => T): { runs?: Record<string, T>; fatal?: string }
export function finishComposeStream<T extends { state: 'running' | 'ok' | 'failed' | 'unknown' }>(runs: Record<string, T>): { finished: true; runs: Record<string, T | (Omit<T, 'state'> & { state: 'unknown' })> }
