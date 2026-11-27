export type PublicIPSource = 'nic' | 'imds' | 'peer' | 'manual'
export type PublicIPStatus = 'observed' | 'none' | 'unknown'

export interface HostAddressFields {
  ip_addrs?: string[] | null
  capabilities?: string[]
}

export interface AddressableServer {
  remote_addr?: string
  host?: HostAddressFields
  capabilities?: string[]
  public_ip?: string | null
  public_ip_source?: PublicIPSource | ''
  lan_ip?: string | null
}
export interface DisplayIPs {
  publicIP: string | null
  publicIPs: string[]
  publicIPSource: PublicIPSource | null
  publicIPStatus: PublicIPStatus
  privateIP: string | null
  privateIPs: string[]
  all: string[]
}
export function parseDisplayIP(value: unknown): { ip: string; family: number; public: boolean; private: boolean } | null
export function resolveServerDisplayIPs(server: AddressableServer | null | undefined): DisplayIPs
export function serverAddressText(server: AddressableServer | null | undefined): string
export function publicAddressHint(ips: DisplayIPs): string
