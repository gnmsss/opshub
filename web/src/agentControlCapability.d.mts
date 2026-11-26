export const agentControlMaxAgeMs: number
export function agentObservationFresh(requestedAt: number | null, now?: number): boolean
export function agentControlCapability(server: { mode?: unknown; online?: unknown; agent_control_tunnel_attached?: unknown } | null | undefined, observation?: { readFailed?: boolean; requestedAt?: number | null; now?: number }): { mayOpen: boolean; label: string }
