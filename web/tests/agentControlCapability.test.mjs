import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {agentControlCapability, agentControlMaxAgeMs, agentObservationFresh} from '../src/agentControlCapability.mjs'

const now = 18_000.5
const agent = {mode:'agent', online:true, agent_control_tunnel_attached:true}
const ready = {requestedAt:now, now}

test('registered Agent heartbeats, control tunnel, and SSH config are separately projected', () => {
  const attached = agentControlCapability(agent,ready)
  assert.equal(attached.mayOpen,true)
  assert.match(attached.label,/仍需服务端校验/)
  const connecting = agentControlCapability({...agent,agent_control_tunnel_attached:false},ready)
  assert.equal(connecting.mayOpen,false)
  assert.match(connecting.label,/Agent 已连接，控制通道尚未就绪/)
  assert.match(agentControlCapability({...agent,online:false,agent_control_tunnel_attached:false},ready).label,/Agent 未连接/)
  assert.match(agentControlCapability({...agent,mode:'ssh'},ready).label,/不适用/)
  assert.equal(agentControlCapability({...agent,mode:'ssh'},ready).mayOpen,false)
})

test('legacy, expired, failed, clock drift and contradictory data never enable live controls', () => {
  for (const old of [undefined,null,1,'true',{},[],false]) {
    assert.equal(agentControlCapability({...agent,agent_control_tunnel_attached:old},ready).mayOpen,false)
  }
  for (const patch of [{readFailed:true},{requestedAt:null},{requestedAt:now+1},{requestedAt:now-agentControlMaxAgeMs},{now:NaN}]) {
    assert.match(agentControlCapability(agent,{...ready,...patch}).label,/未知/)
    assert.equal(agentControlCapability(agent,{...ready,...patch}).mayOpen,false)
  }
  assert.equal(agentControlCapability(agent,{...ready,requestedAt:now-agentControlMaxAgeMs+0.001}).mayOpen,true)
  assert.equal(agentObservationFresh(0,1.25),true)
  assert.equal(agentObservationFresh(2,1.25),false)
  assert.match(agentControlCapability({...agent,online:false},ready).label,/未知/)
})

test('Phase 1 workbench removes 10s observation gate and keeps SSH in secondary drawer', () => {
  const list = readFileSync(new URL('../src/pages/Servers.tsx',import.meta.url),'utf8')
  const detail = readFileSync(new URL('../src/pages/ServerDetail.tsx',import.meta.url),'utf8')
  assert.equal(list.match(/readAgentMetricServers\(/g)?.length,1)
  assert.match(list,/<Drawer[\s\S]*?<SSHConnectionsPanel\b[\s\S]*?\/>/)
  assert.match(detail,/<AgentServerDetail key=\{id\}/)
  assert.match(detail,/<MetricsPanel serverId=\{id\}/)
  assert.doesNotMatch(detail,/livePanel\(|agentObservationFresh\(/)
  for(const tab of ['overview','monitor','terminal','files','services','docker','cron','firewall']) {
    assert.match(detail,new RegExp("key: '"+tab+"'"))
  }
  assert.doesNotMatch(detail,/api\/ssh|\/control-tunnel|\.fetch\(/)
})
