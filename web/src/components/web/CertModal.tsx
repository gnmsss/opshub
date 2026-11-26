import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { App, Button, Descriptions, Divider, Flex, Input, Modal, Popconfirm, Radio, Select, Space, Switch, Tabs, Typography } from 'antd'
import { LockOutlined } from '@ant-design/icons'

import { webApi, webStreams, type Site } from '../../api'
import { wave2Api, type DNSCredential } from '../../services/wave2Api'
import { CERT_ISSUE_CONFIRMED, CERT_ISSUE_FAILED, CERT_OPERATION_WARNING, certificateEvidence, certificateIssueReceipt } from '../../siteCertificateEvidence.mjs'
import IncidentBanner from '../common/IncidentBanner'
import type { StreamJob } from '../StreamOutput'
import CertStatus, { certificateDate } from './CertStatus'

interface Props {
  site: Site
  isCurrent: () => boolean
  claimWrite: () => boolean
  releaseWrite: () => void
  onClose: () => void
  refreshInventory: () => void
  onStart: (job: StreamJob) => void
}

const DNS_PROVIDER_LABEL: Record<string, string> = {
  aliyun: '阿里云 DNS',
  dnspod: '腾讯云 DNSPod',
  cloudflare: 'Cloudflare',
}

export default function CertModal({ site, isCurrent, claimWrite, releaseWrite, onClose, refreshInventory, onStart }: Props) {
  const { message } = App.useApp()
  const hasWildcard = site.domains.some((d) => d.startsWith('*.'))
  const [email, setEmail] = useState('')
  const [challengeType, setChallengeType] = useState<'http-01' | 'dns-01'>(
    site.cert_challenge_type === 'dns-01' || hasWildcard ? 'dns-01' : 'http-01',
  )
  const [dnsCredId, setDnsCredId] = useState<string>(site.cert_dns_credential_id || '')
  const [dnsCreds, setDnsCreds] = useState<DNSCredential[]>([])
  const [cert, setCert] = useState('')
  const [key, setKey] = useState('')
  const [busy, setBusy] = useState(false)
  const [tab, setTab] = useState('acme')
  const alive = useRef(true)
  const acting = useRef(false)
  const emailEdited = useRef(false)

  useLayoutEffect(() => {
    alive.current = true
    return () => { alive.current = false }
  }, [])

  useEffect(() => {
    let current = true
    webApi
      .acmeEmail()
      .then((r) => {
        if (current && alive.current && isCurrent() && !emailEdited.current) setEmail(r.email)
      })
      .catch(() => {})
    const ctrl = new AbortController()
    wave2Api
      .listDNSCredentials(ctrl.signal)
      .then((list) => {
        if (!current || !alive.current) return
        const items = Array.isArray(list) ? list : []
        setDnsCreds(items)
        setDnsCredId((prev) => prev || items[0]?.id || '')
      })
      .catch(() => {})
    return () => {
      current = false
      ctrl.abort()
    }
  }, [isCurrent])

  const evidence = certificateEvidence(site)
  const hasCert = evidence.registration === 'recorded'
  const canOperate = evidence.registration !== 'unknown'
  const isLetsEncrypt = site.cert_issuer === 'letsencrypt' || site.cert_issuer === 'letsencrypt_dns01'

  const issue = () => {
    if (!canOperate || !alive.current || !isCurrent() || acting.current) return
    if (!email.includes('@')) return message.warning('请填写邮箱（用于证书到期提醒）')
    if (challengeType === 'http-01' && hasWildcard) {
      return message.warning('通配符域名 (*.example.com) 需切换到 DNS-01 验证方式')
    }
    if (challengeType === 'dns-01' && !dnsCredId) {
      return message.warning('DNS-01 验证需要先选择一条 DNS 凭据（可在「DNS 凭据」标签页添加）')
    }
    if (!claimWrite()) return
    acting.current = true
    onClose()
    let receipt: ReturnType<typeof certificateIssueReceipt> | undefined
    onStart({
      title: `申请证书结果${challengeType === 'dns-01' ? ' (DNS-01)' : ''}`,
      servers: [{ id: site.server_id, name: site.server_name }],
      run: async (on) => {
        on({ type: 'log', server_id: site.server_id, data: '正在等待服务端申请结果。不会探测网站 HTTPS。\n' })
        receipt ??= certificateIssueReceipt(
          (emit) =>
            webStreams.issueCert(site.id, email.trim(), emit, {
              challenge_type: challengeType,
              dns_credential_id: challengeType === 'dns-01' ? dnsCredId : undefined,
            }),
          site.server_id,
        ).finally(releaseWrite)
        const done = await receipt
        on({ type: 'log', server_id: site.server_id, data: `${done.ok ? CERT_ISSUE_CONFIRMED : CERT_ISSUE_FAILED}\n` })
        on(done)
        on({ type: 'end' })
      },
      footer: (results) =>
        results[site.server_id]?.state === 'ok' && <Typography.Text>{CERT_ISSUE_CONFIRMED}</Typography.Text>,
    })
  }

  const operate = async (write: () => Promise<string>) => {
    if (!canOperate || !alive.current || !isCurrent() || acting.current || !claimWrite()) return
    acting.current = true
    setBusy(true)
    try {
      const receipt = await write()
      if (alive.current && isCurrent()) {
        message.info(receipt)
        onClose()
      }
      refreshInventory()
    } catch {
      if (alive.current && isCurrent()) message.error('未确认操作成功。请重新查看登记记录；这里未核验网站 HTTPS。')
    } finally {
      acting.current = false
      releaseWrite()
      if (alive.current && isCurrent()) setBusy(false)
    }
  }

  const upload = () => {
    if (!cert.trim() || !key.trim()) return message.warning('请同时粘贴证书（PEM）和私钥（PEM）')
    void operate(async () => {
      const res = await webApi.uploadCert(site.id, cert, key)
      if (res.missing?.length) {
        return `${CERT_ISSUE_CONFIRMED}（证书未覆盖域名：${res.missing.join(', ')}）`
      }
      return CERT_ISSUE_CONFIRMED
    })
  }

  const remove = () => {
    void operate(async () => {
      await webApi.removeCert(site.id)
      return '已移除证书登记。'
    })
  }

  const toggle = (field: 'force_https' | 'hsts', val: boolean) => {
    void operate(async () => {
      await webApi.updateSite(site.id, {
        server_id: site.server_id,
        domains: site.domains,
        type: site.type,
        config: { ...site.config, [field]: val },
      })
      return '配置变更已返回保存确认；未核验网站 HTTPS 或浏览器访问结果。'
    })
  }

  const setRenew = (val: boolean) => {
    void operate(async () => {
      await webApi.setAutoRenew(site.id, val)
      return '自动续期设置已返回保存确认。'
    })
  }

  return (
    <Modal
      open
      title={`SSL 证书登记与操作：${site.domains[0]}`}
      onCancel={() => { if (!acting.current) onClose() }}
      footer={null}
      width={640}
      destroyOnHidden
    >
      <div style={{ marginBottom: 12 }}>
        <IncidentBanner
          severity="info"
          dismissible={false}
          title="此处仅显示平台登记的证书记录；申请、上传和保存不核验网站 HTTPS 或公网实际提供的证书。"
        />
      </div>
      {evidence.operationWarning && (
        <div style={{ marginBottom: 12 }}>
          <IncidentBanner
            severity="warning"
            dismissible={false}
            title={CERT_OPERATION_WARNING}
            description="详细错误不在此展示；请先重新读取网站列表并在服务端检查配置。"
          />
        </div>
      )}
      {hasCert && (
        <>
          <Descriptions size="small" column={2} bordered>
            <Descriptions.Item label="登记状态">
              <CertStatus site={site} />
            </Descriptions.Item>
            <Descriptions.Item label="登记来源">{evidence.source}</Descriptions.Item>
            <Descriptions.Item label="登记的到期时间">{certificateDate(site)}</Descriptions.Item>
            <Descriptions.Item label="覆盖域名">{(site.cert_domains ?? []).join(', ') || '—'}</Descriptions.Item>
          </Descriptions>
          <Flex gap={24} wrap style={{ marginTop: 14 }}>
            <Space>
              <Switch checked={site.config.force_https} loading={busy} onChange={(v) => toggle('force_https', v)} />
              <span>强制 HTTPS（HTTP 自动跳转到 HTTPS）</span>
            </Space>
            <Space>
              <Switch checked={site.config.hsts} loading={busy} onChange={(v) => toggle('hsts', v)} />
              <span>启用 HSTS</span>
            </Space>
            {isLetsEncrypt && (
              <Space>
                <Switch checked={site.cert_auto_renew} loading={busy} onChange={(v) => setRenew(v)} />
                <span>到期前自动续期</span>
              </Space>
            )}
          </Flex>
          <Divider />
        </>
      )}

      <Tabs
        activeKey={tab}
        onChange={setTab}
        items={[
          {
            key: 'acme',
            label: hasCert ? "重新申请 Let's Encrypt" : "免费申请 Let's Encrypt",
            children: (
              <Flex vertical gap={12}>
                <Radio.Group
                  optionType="button"
                  value={challengeType}
                  onChange={(e) => setChallengeType(e.target.value as 'http-01' | 'dns-01')}
                  options={[
                    { value: 'http-01', label: 'HTTP-01（公网 80 端口验证）' },
                    { value: 'dns-01', label: 'DNS-01（支持 *.通配符 / 内网主机）' },
                  ]}
                />

                {challengeType === 'http-01' ? (
                  <IncidentBanner
                    severity="info"
                    dismissible={false}
                    title={`签发前提：域名（${site.domains.join(', ')}）已解析到此服务器且公网 80 端口可达。`}
                  />
                ) : (
                  <Flex vertical gap={8}>
                    <IncidentBanner
                      severity="info"
                      dismissible={false}
                      title="DNS-01 自动写入 TXT 验证记录，支持通配符证书（*.example.com）且无需公网开放 80 端口。"
                    />
                    <Select
                      placeholder="选择 DNS 服务商凭据（阿里云 / DNSPod / Cloudflare）"
                      value={dnsCredId || undefined}
                      onChange={setDnsCredId}
                      notFoundContent="尚未配置 DNS 凭据，请先在网站页「DNS 凭据」标签添加"
                      options={dnsCreds.map((c) => ({
                        value: c.id,
                        label: `${c.name} · ${DNS_PROVIDER_LABEL[c.provider] ?? c.provider} (${c.credential_hint || '已加密'})`,
                      }))}
                    />
                  </Flex>
                )}

                <Input
                  placeholder="邮箱地址（如 admin@example.com）"
                  value={email}
                  onChange={(e) => { emailEdited.current = true; setEmail(e.target.value) }}
                />
                <Flex justify="space-between" align="center">
                  <Button type="primary" icon={<LockOutlined />} loading={busy} onClick={issue}>
                    {challengeType === 'dns-01' ? '使用 DNS-01 一键申请' : '一键申请并启用'}
                  </Button>
                  {hasCert && (
                    <Popconfirm title="移除证书后站点将退回 HTTP" onConfirm={remove}>
                      <Button danger disabled={busy}>移除证书</Button>
                    </Popconfirm>
                  )}
                </Flex>
              </Flex>
            ),
          },
          {
            key: 'upload',
            label: '上传自有证书',
            children: (
              <Flex vertical gap={10}>
                <Typography.Text type="secondary">
                  从阿里云、腾讯云、Cloudflare 等下载 Nginx 格式证书，分别粘贴证书链（.pem / .crt）和私钥（.key）。
                </Typography.Text>
                <Input.TextArea
                  rows={5}
                  placeholder="-----BEGIN CERTIFICATE-----&#10;..."
                  value={cert}
                  onChange={(e) => setCert(e.target.value)}
                  style={{ fontFamily: 'monospace', fontSize: 12 }}
                />
                <Input.TextArea
                  rows={5}
                  placeholder="-----BEGIN PRIVATE KEY-----&#10;..."
                  value={key}
                  onChange={(e) => setKey(e.target.value)}
                  style={{ fontFamily: 'monospace', fontSize: 12 }}
                />
                <Flex justify="space-between">
                  <Button type="primary" loading={busy} onClick={upload}>
                    保存并启用
                  </Button>
                  {hasCert && (
                    <Popconfirm title="移除证书后站点将退回 HTTP" onConfirm={remove}>
                      <Button danger disabled={busy}>移除证书</Button>
                    </Popconfirm>
                  )}
                </Flex>
              </Flex>
            ),
          },
        ]}
      />
    </Modal>
  )
}
