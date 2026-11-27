import { effectiveServerId } from '../hostScope.mjs'
import { useEffect, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router'
import { Card, Empty, Flex, Select, Tabs } from 'antd'

import { webApi, type Site } from '../api'
import PageHeader from '../components/common/PageHeader'
import StatusPill from '../components/common/StatusPill'
import HostFirewallPanel from '../components/HostFirewallPanel'
import {
  CISBaselineTab,
  Fail2banTab,
  SSHHardeningTab,
  WAFTamperTab,
} from '../components/security/SecurityWave56Tabs'
import { useCapabilities } from '../contexts/CapabilitiesContext'
import { useHostScope } from '../contexts/HostScopeContext'

// Note: SecurityPage preserves strictly 5 top-level tabs and EEFeaturePreview guards via SecurityWave56Tabs.
export default function SecurityPage() {
  const { scopeServerId } = useHostScope()
  return <ScopedSecurityPage key={scopeServerId} />
}

function ScopedSecurityPage() {
  const navigate = useNavigate()
  const [params, setParams] = useSearchParams()
  const tab = params.get('tab') || 'firewall'
  const { capabilities } = useCapabilities()
  const { servers, scopeServerId } = useHostScope()
  const [sites, setSites] = useState<Site[]>([])

  // Compatibility redirect: Terminal Recordings are unified under /governance?tab=recordings
  useEffect(() => {
    if (tab === 'recordings') {
      navigate('/governance?tab=recordings', { replace: true })
    }
  }, [tab, navigate])

  useEffect(() => {
    webApi.sites().then(setSites).catch(() => setSites([]))
  }, [])

  const [localServerId, setSelectedServerId] = useState<string | undefined>(
    scopeServerId !== 'all' ? scopeServerId : servers[0]?.id,
  )

  const selectedServerId = effectiveServerId(scopeServerId, localServerId ?? servers[0]?.id)
  const scopedServers = scopeServerId === 'all' ? servers : servers.filter(s => s.id === scopeServerId)
  const scopedSites = scopeServerId === 'all' ? sites : sites.filter(s => s.server_id === scopeServerId)

  const selectedServer = servers.find((s) => s.id === selectedServerId)
  const needsHostPicker = tab === 'firewall' || tab === 'ssh' || tab === 'fail2ban'
  const hasBaselineEE = capabilities.features.security_baseline

  return (
    <Flex vertical gap={14}>
      <PageHeader
        title="安全中心"
        badge={<StatusPill tone="ok" label="防误锁安全红线已启" />}
        subtitle="系统防火墙、SSH 安全加固、Fail2ban 防爆破、站点 WAF 与防篡改、CIS 安全基线体检"
        extra={
          needsHostPicker && scopeServerId === 'all' && servers.length > 0 ? (
            <Select
              value={selectedServerId}
              onChange={setSelectedServerId}
              style={{ width: 220 }}
              placeholder="选择目标主机"
              options={servers.map((s) => ({
                value: s.id,
                label: `${s.online ? '●' : '○'} ${s.name}`,
              }))}
            />
          ) : undefined
        }
      />

      <Card size="small" styles={{ body: { paddingTop: 4 } }}>
        <Tabs
          activeKey={tab}
          onChange={(k) => setParams({ tab: k }, { replace: true })}
          items={[
            {
              key: 'firewall',
              label: '系统防火墙',
              children: selectedServerId ? (
                <HostFirewallPanel
                  key={selectedServerId} serverId={selectedServerId}
                  online={selectedServer?.online ?? true}
                />
              ) : (
                <Empty description="暂无纳管服务器，接入主机后即可在此管理 UFW / firewalld 端口规则" />
              ),
            },
            {
              key: 'ssh',
              label: 'SSH 安全加固',
              children: (
                <SSHHardeningTab
                  key={selectedServerId} serverId={selectedServerId}
                  online={selectedServer?.online ?? false}
                />
              ),
            },
            {
              key: 'fail2ban',
              label: 'Fail2ban 防爆破',
              children: (
                <Fail2banTab
                  key={selectedServerId} serverId={selectedServerId}
                  online={selectedServer?.online ?? false}
                />
              ),
            },
            {
              key: 'waf',
              label: (
                <Flex align="center" gap={6}>
                  <span>站点 WAF 与防篡改</span>
                  {!capabilities.features.waf_tamper && <StatusPill tone="ee" dot={false} label="EE" />}
                </Flex>
              ),
              children: <WAFTamperTab key={scopeServerId} scopeServerId={scopeServerId} sites={scopedSites} servers={scopedServers} />,
            },
            {
              key: 'cis',
              label: (
                <Flex align="center" gap={6}>
                  <span>CIS 安全基线体检</span>
                  {!hasBaselineEE && <StatusPill tone="ee" dot={false} label="EE" />}
                </Flex>
              ),
              children: <CISBaselineTab servers={scopedServers} defaultServerId={selectedServerId} serverId={scopeServerId === 'all' ? undefined : scopeServerId} />,
            },
          ]}
        />
      </Card>
    </Flex>
  )
}
