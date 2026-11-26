// Interpret only the control tunnel observation in the existing read-only
// inventory response. The request start conservatively bounds its age,
// including a delayed response. No call, credential check, or permission grant.
export const agentControlMaxAgeMs = 10_000

export function agentObservationFresh(requestedAt, now = performance.now()) {
  return Number.isFinite(now) && Number.isFinite(requestedAt) && requestedAt >= 0 &&
    requestedAt <= now && now - requestedAt < agentControlMaxAgeMs
}

export function agentControlCapability(server, { readFailed = false, requestedAt = null, now = performance.now() } = {}) {
  if (server?.mode !== 'agent') return { mayOpen: false, label: '不适用（不是 Agent 模式）' }
  if (readFailed || !agentObservationFresh(requestedAt, now) || typeof server.online !== 'boolean' || typeof server.agent_control_tunnel_attached !== 'boolean' ||
      server.online === false && server.agent_control_tunnel_attached === true) {
    return { mayOpen: false, label: '当前控制通道状态未知' }
  }
  if (!server.online) return { mayOpen: false, label: 'Agent 未连接，无控制通道' }
  if (!server.agent_control_tunnel_attached) return { mayOpen: false, label: 'Agent 已连接，控制通道尚未就绪' }
  return { mayOpen: true, label: '已观察到控制通道，具体操作仍需服务端校验' }
}
