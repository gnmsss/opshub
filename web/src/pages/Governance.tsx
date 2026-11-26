import { useSearchParams } from 'react-router'
import { Card, Flex, Tabs } from 'antd'

import EEFeaturePreview from '../components/common/EEFeaturePreview'
import PageHeader from '../components/common/PageHeader'
import StatusPill from '../components/common/StatusPill'

export default function GovernancePage() {
  const [params, setParams] = useSearchParams()
  const tab = params.get('tab') || 'orgs'

  const setTab = (next: string) => {
    const nextParams = new URLSearchParams(params)
    nextParams.set('tab', next)
    if (next !== 'approvals') nextParams.delete('proposal')
    setParams(nextParams, { replace: true })
  }

  return (
    <Flex vertical gap={14}>
      <PageHeader
        title="治理中心"
        badge={<StatusPill tone="brand" dot={false} label="✦ EE 企业版能力预览" />}
        subtitle="多组织与资源组隔离、自定义角色 RBAC & SoD 防自批、ChangeGate 高危变更审批与 JIT 提权、堡垒机终端录像审计与企业 SSO"
      />

      <Card size="small" styles={{ body: { paddingTop: 4 } }}>
        <Tabs
          activeKey={tab}
          onChange={setTab}
          items={[
            {
              key: 'orgs',
              label: (
                <Flex align="center" gap={6}>
                  <span>组织与资源组</span>
                  <StatusPill tone="ee" dot={false} label="EE" />
                </Flex>
              ),
              children: (
                <EEFeaturePreview
                  title="多组织、项目与资源组隔离"
                  subtitle="建立「组织 → 项目/环境 → 资源组」三级隔离模型，主机、站点、数据库与审计日志按组织边界严格隔离，越权访问 403 零泄露。"
                  cards={[
                    { title: '三级资产归属树', description: '按业务线/环境划分资源组，顶栏一键切换当前组织视角。' },
                    { title: '服务端强隔离校验', description: '全量宿主机、站点与备份接口基于 org_id 强校验，拒绝越权读取。' },
                    { title: 'CE 存量永不锁死', description: '社区版单组织 3 机免费运维与数据导出永久可用，导入 License 即刻扩展。' },
                  ]}
                />
              ),
            },
            {
              key: 'rbac',
              label: (
                <Flex align="center" gap={6}>
                  <span>自定义角色与 RBAC</span>
                  <StatusPill tone="ee" dot={false} label="EE" />
                </Flex>
              ),
              children: (
                <EEFeaturePreview
                  title="细粒度自定义 RBAC 与职责分离（SoD）"
                  subtitle="支持可视化「模块 × 动作 × 作用范围」权限矩阵，实时拦截申请人与审批人角色互斥冲突。"
                  cards={[
                    { title: '资源×动作权限矩阵', description: '精细控制查看、新建、修改发布、删除、执行与高危审批 6 档动作。' },
                    { title: '硬 SoD 职责分离', description: '内置申请人 / 审批人 / 审计员标签，可视化拦截自批权限组合。' },
                    { title: '按资源组最小授权', description: '成员仅操作指定生产/预发资源组，越权请求服务端直接拦截。' },
                  ]}
                />
              ),
            },
            {
              key: 'approvals',
              label: (
                <Flex align="center" gap={6}>
                  <span>高危审批与 JIT</span>
                  <StatusPill tone="ee" dot={false} label="EE" />
                </Flex>
              ),
              children: (
                <EEFeaturePreview
                  title="ChangeGate 高危变更审批流与 JIT 临时提权"
                  subtitle="高危操作自动返回 202 APPROVAL_REQUIRED 生成 SHA-256 防篡改提案，支持立即 15m 票据或维护窗口执行，以及限时 JIT 提权到期自动断连。"
                  cards={[
                    { title: '脱敏 Diff & SHA-256 核验', description: '审批抽屉自动脱敏密码与密钥，校验 expected_revision 防陈旧覆盖（409 CONFLICT）。' },
                    { title: '双执行时机 + 禁自批', description: '支持立即签发 15m 票据或排入维护窗口，服务端与 DB 双层封堵自批。' },
                    { title: 'JIT 临时提权倒计时', description: '临时排障权限按分钟授出，到期毫秒级收回并强制切断活跃 PTY 会话。' },
                  ]}
                />
              ),
            },
            {
              key: 'recordings',
              label: (
                <Flex align="center" gap={6}>
                  <span>终端录像审计</span>
                  <StatusPill tone="ee" dot={false} label="EE" />
                </Flex>
              ),
              children: (
                <EEFeaturePreview
                  title="堡垒机 Web 终端录像回放与高危命令拦截"
                  subtitle="全量录制 Web PTY 与容器 Exec 会话为分块 AEAD 加密 asciicast v2 录像，支持倍速回放、高危命令打点与实时阻断。"
                  cards={[
                    { title: '密码自动脱敏 · 分块加密', description: '仅覆盖 PTY 主通道并抑制无回显密码输入，64KB 分块 AEAD 加密 + SHA-256 验真。' },
                    { title: '内置影院回放与红点跳转', description: '0.5x–4x 倍速播放与时间轴高危打点，点击红点直达拦截瞬间。' },
                    { title: '高危命令阻断 / 转审批', description: '自定义正则拦截 rm -rf /、mkfs 等危险指令，支持阻断、告警或挂起转审批。' },
                  ]}
                />
              ),
            },
            {
              key: 'sso',
              label: (
                <Flex align="center" gap={6}>
                  <span>企业 SSO 与目录同步</span>
                  <StatusPill tone="ee" dot={false} label="EE" />
                </Flex>
              ),
              children: (
                <EEFeaturePreview
                  title="企业单点登录（OIDC / SAML / LDAP）与组织目录同步"
                  subtitle="无缝对接企业 IdP 与企微/飞书/钉钉通讯录，实现首次登录自动建号、部门角色映射与员工离职秒级踢下线。"
                  cards={[
                    { title: '多协议统一认证', description: '支持 OIDC、SAML 2.0、LDAP/AD 与本地应急管理员双轨兜底登录。' },
                    { title: '通讯录定时同步', description: '对接企业微信、飞书、钉钉定时拉取组织架构与成员状态。' },
                    { title: '离职自动吊销会话', description: '目录侧停用账号后自动禁用 OpsHub 账号并强制吊销全部活跃 Session。' },
                  ]}
                />
              ),
            },
          ]}
        />
      </Card>
    </Flex>
  )
}
