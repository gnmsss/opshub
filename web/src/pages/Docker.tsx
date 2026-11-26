import { useSearchParams } from 'react-router'
import { Card, Flex, Tabs } from 'antd'

import PageHeader from '../components/common/PageHeader'
import StatusPill from '../components/common/StatusPill'
import ComposeView from '../components/docker/ComposeView'
import ContainersView from '../components/docker/ContainersView'
import { NetworksView, RegistriesView, VolumesView } from '../components/docker/DockerResourcesPanel'
import ImagesView from '../components/docker/ImagesView'
import { useHostScope } from '../contexts/HostScopeContext'

/** Docker across all servers (or scoped host): containers, images, compose, networks, volumes, registries. */
export default function DockerPage() {
  const [params, setParams] = useSearchParams()
  const { scopeServerId, selectedServer } = useHostScope()
  const tab = params.get('tab') || 'containers'
  const scopedId = scopeServerId === 'all' ? undefined : scopeServerId

  return (
    <Flex vertical gap={14}>
      <PageHeader
        title="容器与 Compose 编排"
        badge={
          <StatusPill
            tone={selectedServer ? 'brand' : 'ok'}
            label={selectedServer ? `作用域：${selectedServer.name}` : '跨主机聚合视图'}
          />
        }
        subtitle="容器创建重建、终端 Exec、Compose 审批探针发布、镜像导入导出及网络/数据卷/私有仓库管理"
      />
      <Card size="small" styles={{ body: { paddingTop: 4 } }}>
        <Tabs
          activeKey={tab}
          onChange={(t) => setParams({ tab: t }, { replace: true })}
          destroyOnHidden
          items={[
            { key: 'containers', label: '容器', children: <ContainersView serverId={scopedId} /> },
            { key: 'compose', label: 'Compose 项目', children: <ComposeView serverId={scopedId} /> },
            { key: 'images', label: '镜像', children: <ImagesView serverId={scopedId} /> },
            { key: 'networks', label: '网络', children: <NetworksView serverId={scopedId} /> },
            { key: 'volumes', label: '数据卷', children: <VolumesView serverId={scopedId} /> },
            { key: 'registries', label: '私有镜像仓库', children: <RegistriesView /> },
          ]}
        />
      </Card>
    </Flex>
  )
}
