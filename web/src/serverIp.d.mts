export interface AddressableServer { remote_addr?: string; host?: { ip_addrs?: string[] | null } }
export interface DisplayIPs { primary: string; secondary: string[]; publicIPs: string[]; privateIPs: string[]; all: string[]; primaryKind: 'public' | 'private' | 'unknown' }
export function parseDisplayIP(value: unknown): { ip: string; family: number; public: boolean } | null
export function resolveServerDisplayIPs(server: AddressableServer | null | undefined): DisplayIPs
