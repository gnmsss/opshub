import { useEffect, useRef, useState } from 'react'
import { Button, Flex, Modal, Spin, Steps, Tabs, Typography } from 'antd'
import dayjs from 'dayjs'

import { api, type EnrollToken } from '../api'
import { useCapabilities } from '../contexts/CapabilitiesContext'
import { isQuotaExceededError } from '../services/capabilities'
import FieldHint from './common/FieldHint'
import IncidentBanner from './common/IncidentBanner'
import StatusPill from './common/StatusPill'
import SSHConnectionsPanel from './SSHConnectionsPanel'

interface Props {
  open: boolean
  onClose: () => void
  /** Current number of registered servers; used to detect the new one appearing. */
  serverCount: number
}

export default function AddServerModal({ open, onClose, serverCount }: Props) {
  const { openQuotaModal } = useCapabilities()
  const [tab, setTab] = useState<'agent' | 'ssh'>('agent')
  const [token, setToken] = useState<EnrollToken | null>(null)
  const [error, setError] = useState<string | null>(null)
  const baseline = useRef(serverCount)

  useEffect(() => {
    if (!open) return
    setTab('agent')
    setToken(null)
    setError(null)
    baseline.current = serverCount
    api
      .createEnrollToken()
      .then(setToken)
      .catch((e: Error) => {
        if (isQuotaExceededError(e)) {
          onClose()
          openQuotaModal('hosts')
          return
        }
        setError(e.message)
      })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open])

  const joined = token !== null && serverCount > baseline.current

  return (
    <Modal
      title={
        <Flex align="center" gap={8}>
          <span>接入服务器</span>
          <StatusPill tone="ok" label="mTLS 出站长连接" />
        </Flex>
      }
      open={open}
      onCancel={onClose}
      width={780}
      footer={<Button onClick={onClose}>{joined ? '完成' : '关闭'}</Button>}
      destroyOnHidden
    >
      <Tabs
        activeKey={tab}
        onChange={(k) => setTab(k as 'agent' | 'ssh')}
        items={[
          {
            key: 'agent',
            label: 'Agent 一键接入（推荐）',
            children: (
              <Flex vertical gap={12}>
                {error && <IncidentBanner severity="error" title={error} dismissible={false} />}
                {!token && !error && (
                  <Flex justify="center" style={{ padding: 24 }}>
                    <Spin />
                  </Flex>
                )}
                {token && (
                  <Steps
                    orientation="vertical"
                    size="small"
                    current={joined ? 2 : 1}
                    items={[
                      {
                        title: '在目标 Linux 服务器以 root 执行一键安装命令',
                        description: (
                          <div style={{ marginTop: 8 }}>
                            <div
                              className="oh-code-surface"
                              style={{ padding: '10px 12px', marginBottom: 6, wordBreak: 'break-all' }}
                            >
                              <Typography.Paragraph
                                copyable={{ text: token.command }}
                                style={{ margin: 0, color: 'var(--oh-code-fg)', fontFamily: 'inherit', fontSize: 12 }}
                              >
                                {token.command}
                              </Typography.Paragraph>
                            </div>
                            <FieldHint>
                              一次性令牌将于 {dayjs.unix(token.expires_at).fromNow()}失效；目标机无需开放任何入站端口。
                            </FieldHint>
                          </div>
                        ),
                      },
                      {
                        title: '等待 Agent 建立连接并上线',
                        description: joined
                          ? '服务器已成功接入并上线'
                          : '执行命令后数秒内将自动出现在服务器列表中…',
                      },
                    ]}
                  />
                )}
              </Flex>
            ),
          },
          {
            key: 'ssh',
            label: 'SSH 连接配置（仅保存登记）',
            children: <SSHConnectionsPanel />,
          },
        ]}
      />
    </Modal>
  )
}
