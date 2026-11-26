import { useEffect, useRef, useState } from 'react'
import { Button, Checkbox, Flex, Input, InputNumber, Modal, Select, Table, Typography } from 'antd'
import { sshCapability } from '../sshCapability.mjs'
import {
  sshConnectionsApi, fingerprintEd25519, validateSSHInput, canKeepCredential, canonicalSSHHost, requiresSSHHostConfirmation,
  type SSHConnection, type SSHInput,
} from '../sshConnections.mjs'
import { wave5Api } from '../services/wave5Api'
import FieldHint from './common/FieldHint'
import IncidentBanner from './common/IncidentBanner'
import StatusPill from './common/StatusPill'

const emptyInput = (): SSHInput => ({
  name: '', host: '', port: 22, username: '', auth_type: 'password', host_public_key: '',
})

export default function SSHConnectionsPanel({ onConvertToAgent }: { onConvertToAgent?: (row: SSHConnection) => void } = {}) {
  const [rows, setRows] = useState<SSHConnection[]>([])
  const [loaded, setLoaded] = useState(false)
  const [listError, setListError] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)
  const [open, setOpen] = useState(false)
  const [mode, setMode] = useState<'create' | 'edit' | 'delete' | 'verify'>('create')
  const [baseline, setBaseline] = useState<SSHConnection | null>(null)
  const [input, setInput] = useState<SSHInput>(emptyInput)
  const [credential, setCredential] = useState('')
  const [credentialAction, setCredentialAction] = useState<'keep' | 'replace'>('replace')
  const [resolvedFingerprint, setResolvedFingerprint] = useState<{ key: string; value: string } | null>(null)
  const [pinConfirmation, setPinConfirmation] = useState('')
  const [typedId, setTypedId] = useState('')
  const [ack, setAck] = useState(false)
  const [uncertain, setUncertain] = useState(false)
  const alive = useRef(true)
  const gate = useRef(false)
  const epoch = useRef(0)
  const readController = useRef<AbortController | null>(null)
  const actionController = useRef<AbortController | null>(null)

  const clearConfirmation = () => { setAck(false); setPinConfirmation(''); setTypedId('') }
  const load = async () => {
    readController.current?.abort()
    const controller = new AbortController()
    readController.current = controller
    setLoaded(false)
    setListError('')
    try {
      const result = await sshConnectionsApi.list(controller.signal)
      if (alive.current && readController.current === controller && !controller.signal.aborted) {
        setRows(result)
        setLoaded(true)
      }
    } catch {
      if (alive.current && readController.current === controller && !controller.signal.aborted) {
        setListError('SSH 配置列表未读取，不能当作没有配置。旧列表仅供参考，不能作为修改基线。')
      }
    }
  }

  useEffect(() => {
    alive.current = true
    void load()
    return () => {
      alive.current = false
      epoch.current++
      readController.current?.abort()
      actionController.current?.abort()
    }
  }, [])

  const fingerprintKey = open && (mode === 'create' || mode === 'edit' && baseline !== null) ? input.host_public_key : ''
  const fingerprint = fingerprintKey && resolvedFingerprint?.key === fingerprintKey ? resolvedFingerprint.value : ''

  useEffect(() => {
    let current = true
    setResolvedFingerprint(null)
    if (fingerprintKey) {
      void fingerprintEd25519(fingerprintKey).then(value => {
        if (current) setResolvedFingerprint({ key: fingerprintKey, value })
      }).catch(() => { if (current) setResolvedFingerprint(null) })
    }
    return () => { current = false }
  }, [fingerprintKey])

  const change = <K extends keyof SSHInput>(key: K, value: SSHInput[K]) => {
    const next = { ...input, [key]: value }
    setInput(old => ({ ...old, [key]: value }))
    if (['host', 'port', 'username', 'auth_type'].includes(key) && !canKeepCredential(input, next)) {
      setCredentialAction('replace')
      setCredential('')
    }
    clearConfirmation()
    setError('')
  }

  const beginCreate = () => {
    if (gate.current || uncertain || !loaded) return
    epoch.current++
    setMode('create'); setBaseline(null); setInput(emptyInput())
    setCredential(''); setCredentialAction('replace'); clearConfirmation()
    setError(''); setNotice(''); setOpen(true)
  }

  const beginExisting = async (row: SSHConnection, nextMode: 'edit' | 'delete' | 'verify') => {
    if (gate.current || uncertain || !loaded) return
    gate.current = true
    setBusy(true); setMode(nextMode); setOpen(true); setBaseline(null); setInput(emptyInput()); setResolvedFingerprint(null)
    setCredential(''); clearConfirmation(); setError(''); setNotice('')
    const generation = ++epoch.current
    const controller = new AbortController()
    actionController.current = controller
    try {
      const connection = await sshConnectionsApi.get(row.server_id, controller.signal)
      if (!alive.current || generation !== epoch.current || controller.signal.aborted) return
      if (nextMode === 'verify' && (connection.loopback_check_available !== true || connection.revision !== row.revision)) {
        setError('该配置的当前版本未获回环验证授权。没有发起连接。')
        return
      }
      setBaseline(connection)
      setInput({ name: connection.name, host: connection.host, port: connection.port,
        username: connection.username, auth_type: connection.auth_type, host_public_key: connection.host_public_key })
      setCredentialAction('keep')
    } catch {
      if (alive.current && generation === epoch.current) setError('未取得该连接的最新版本。不能用旧列表发起操作。')
    } finally {
      if (alive.current && generation === epoch.current) { gate.current = false; setBusy(false) }
    }
  }

  let canonicalHost = ''
  let confirmHost: boolean | null = null
  try {
    canonicalHost = canonicalSSHHost(input.host)
    if (mode === 'edit' && baseline) confirmHost = requiresSSHHostConfirmation(baseline, input)
  } catch { /* Incomplete input cannot confirm a target. */ }
  const keepAllowed = !!baseline && canKeepCredential(baseline, input)
  const close = () => {
    if (busy) return
    epoch.current++
    actionController.current?.abort()
    setOpen(false); setCredential(''); setInput(emptyInput()); setBaseline(null)
    clearConfirmation()
  }

  const submit = async () => {
    if (gate.current || uncertain || !ack || (mode !== 'create' && !baseline)) return
    if (mode === 'verify') {
      if (!baseline || baseline.loopback_check_available !== true) return
      gate.current = true; setBusy(true); setError('')
      const scoped = baseline
      const generation = ++epoch.current
      const controller = new AbortController()
      actionController.current = controller
      try {
        const result = await sshConnectionsApi.verifyLoopback(scoped, controller.signal)
        if (!alive.current || generation !== epoch.current || controller.signal.aborted) return
        setNotice(`配置 ${result.id} · 版本 ${result.revision}：${result.message} 这不是实时在线状态。`)
        setOpen(false); setBaseline(null); clearConfirmation()
      } catch {
        if (alive.current && generation === epoch.current && !controller.signal.aborted) {
          setError('本次验证未得到当前版本的确认。请求可能已尝试认证，不自动重发。')
          setBaseline(null); clearConfirmation()
        }
      } finally {
        if (alive.current && generation === epoch.current) { gate.current = false; setBusy(false) }
      }
      return
    }
    if (mode === 'delete' && typedId !== baseline!.server_id) return
    let validated: SSHInput | undefined
    if (mode !== 'delete') {
      if (!fingerprint || (mode === 'edit' && (confirmHost === null || confirmHost && pinConfirmation !== fingerprint))) return
      if (mode === 'edit' && credentialAction === 'keep' && !keepAllowed) return
      try {
        validated = validateSSHInput({ ...input, ...(mode === 'create' || credentialAction === 'replace' ? { credential } : {}) }, mode === 'create' || credentialAction === 'replace')
      } catch {
        setError('配置格式不符合要求。请检查地址、用户名、Ed25519 主机公钥及凭据格式和长度；不会读取本机文件补全。')
        return
      }
    }
    gate.current = true
    setBusy(true); setUncertain(true); setCredential(''); setError('')
    const generation = ++epoch.current
    const controller = new AbortController()
    actionController.current = controller
    try {
      if (mode === 'delete') await sshConnectionsApi.remove(baseline!, controller.signal)
      else if (mode === 'create') await sshConnectionsApi.create(validated!, controller.signal)
      else await sshConnectionsApi.update(baseline!, validated!, credentialAction, confirmHost ? pinConfirmation : undefined, controller.signal)
      if (!alive.current || generation !== epoch.current || controller.signal.aborted) return
      setUncertain(false); setOpen(false); setInput(emptyInput()); setBaseline(null); clearConfirmation()
      setNotice(mode === 'delete' ? '已删除这条主控 SSH 配置，不影响远端主机或文件。' : 'SSH 连接配置已保存。本次没有连接远端，不代表凭据可用或主机在线。')
      void load()
    } catch {
      if (alive.current && generation === epoch.current) {
        setError('提交结果未确认，可能已保存或删除。本页禁止重复提交；凭据输入已清空。请重新读取配置核对，不自动重发。')
      }
    } finally {
      if (validated) delete validated.credential
      if (alive.current && generation === epoch.current) { gate.current = false; setBusy(false) }
    }
  }

  const topIssues: string[] = []
  if (uncertain) topIssues.push('有一次提交结果未知，本页保持只读（读取列表不会自动解除此锁，也不会重发，请核对实际保存状态后再决定下一步）')
  if (listError) topIssues.push(listError)

  return <Flex vertical gap={14}>
    <Flex justify="space-between" align="center" wrap="wrap" gap={8}>
      <Flex align="center" gap={8} wrap="wrap">
        <StatusPill
          tone="brand"
          label="仅保存配置 · 不自动连远端"
          tooltip="请仅通过可信 HTTPS 控制台提交凭据；公钥指纹需独立核对。保存不会自动发起 SSH 连接，也不提供在线监测、终端或文件操作。"
        />
        {notice && <StatusPill tone="ok" label={notice} />}
      </Flex>
      <Flex gap={8} wrap>
        <Button size="small" disabled={busy} onClick={() => void load()}>刷新配置</Button>
        <Button size="small" type="primary" disabled={busy || uncertain || !loaded} onClick={beginCreate}>新建 SSH 配置</Button>
      </Flex>
    </Flex>
    {topIssues.length > 0 && <IncidentBanner severity="warning" title={topIssues.join('；')} dismissible={false} />}
    <Table<SSHConnection> rowKey="server_id" dataSource={rows} pagination={{ pageSize: 20, showSizeChanger: false }} scroll={{ x: 900 }} locale={{ emptyText: loaded ? '没有已登记的 SSH 配置' : '配置列表尚未确认' }} columns={[
      { title: '名称 / ID', render: (_, row) => <Typography.Text style={{ overflowWrap: 'anywhere' }}>{row.name}<br />{row.server_id}</Typography.Text> },
      { title: '目标', render: (_, row) => <Typography.Text style={{ overflowWrap: 'anywhere' }}>{row.username}@{row.host}:{row.port}</Typography.Text> },
      { title: '主机公钥指纹', dataIndex: 'host_key_fingerprint', render: value => <Flex vertical gap={4}><StatusPill tone="ok" dot={false} label="Host Key 已 Pin" /><Typography.Text className="oh-mono" style={{ overflowWrap: 'anywhere', fontSize: 11.5 }}>{value}</Typography.Text></Flex> },
      { title: '当前能力', render: (_, row) => {
        const status = sshCapability({mode:row.mode,revision:row.revision,confirmed:loaded && !uncertain})
        return <Flex vertical gap={4}><StatusPill tone="brand" dot={false} label="SSH 免装模式" /><Typography.Text>{status.configuration}</Typography.Text><Typography.Text type="secondary">{!loaded || uncertain ? '列表仅供核对，不代表最新保存状态。' : ''}{loaded && !uncertain && row.loopback_check_available === true ? '可手动核验一次回环认证' : status.verification}</Typography.Text><Typography.Text type="secondary">{status.operations}</Typography.Text></Flex>
      } },
      { title: '操作', render: (_, row) => <Flex gap={8} wrap="wrap"><Button size="small" type="primary" disabled={busy || uncertain || !loaded} onClick={() => { if (onConvertToAgent) { onConvertToAgent(row) } else { setNotice(`请在「服务器资产 → 接入服务器」为 ${row.name} (${row.host}) 生成一次性 Agent mTLS 安装命令并完成纳管。`) } }}>转为 Agent</Button><Button size="small" disabled={busy || uncertain || !loaded} onClick={async () => { try { const res = await wave5Api.pollSSHMetrics(row.server_id); setNotice(`SSH 免装采集完成：主机 ${res.server_id}，采集 ${res.disks?.length ?? 0} 个磁盘挂载点`) } catch (e) { setError((e as Error).message) } }}>采集指标</Button><Button size="small" disabled={busy || uncertain || !loaded} onClick={() => void beginExisting(row, 'edit')}>编辑</Button>{row.loopback_check_available === true && <Button size="small" disabled={busy || uncertain || !loaded} onClick={() => void beginExisting(row, 'verify')}>验证回环认证</Button>}<Button size="small" danger disabled={busy || uncertain || !loaded} onClick={() => void beginExisting(row, 'delete')}>删除配置</Button></Flex> },
    ]} />
    <Modal open={open} width={760} title={mode === 'create' ? '新建 SSH 配置' : mode === 'edit' ? '编辑 SSH 配置' : mode === 'verify' ? '进行一次 SSH 回环认证' : '删除主控 SSH 配置'} onCancel={close} closable={!busy} keyboard={!busy} mask={{ closable: !busy }} destroyOnHidden footer={<Flex justify="end" gap={8}><Button disabled={busy} onClick={close}>关闭</Button><Button danger={mode === 'delete'} type="primary" disabled={busy || uncertain || !ack || (mode !== 'create' && !baseline) || (mode === 'verify' ? baseline?.loopback_check_available !== true : mode === 'delete' ? typedId !== baseline?.server_id : !fingerprint || mode === 'edit' && (confirmHost === null || confirmHost && pinConfirmation !== fingerprint || credentialAction === 'keep' && !keepAllowed))} onClick={() => void submit()}>{mode === 'verify' ? '确认认证一次' : mode === 'delete' ? '确认删除这条配置' : '确认仅保存配置'}</Button></Flex>}>
      <Flex vertical gap={12}>
        {error && <IncidentBanner severity="warning" title={error} dismissible={false} />}
        <div style={{ padding: '8px 12px', borderRadius: 8, background: 'var(--oh-bg-subtle)', border: '1px solid var(--oh-border)' }}>
          <StatusPill
            tone={mode === 'verify' || mode === 'delete' ? 'warn' : 'brand'}
            label={
              mode === 'verify'
                ? '只建立一次回环 SSH 认证后断开'
                : uncertain
                  ? sshCapability({ uncertain: true }).configuration
                  : mode === 'delete'
                    ? '仅管理主控配置，不操作远端'
                    : sshCapability({ draft: true }).configuration
            }
          />
          <FieldHint>
            {mode === 'verify'
              ? '使用精确配置版本保存的未加密 OpenSSH Ed25519 私钥及独立核对的主机指纹。认证可能出现在对端审计，不开会话、不运行命令，不会自动重试。'
              : `${sshCapability().verification}；${sshCapability().operations}。${sshCapability().evidence}${mode === 'edit' && !uncertain ? ' 未提交的表单不改变已保存配置，只有本次保存取得明确回执后才确认新版本。' : ''}`}
          </FieldHint>
        </div>
        {baseline && <Typography.Text style={{ overflowWrap: 'anywhere' }}>配置 ID {baseline.server_id} · 基线版本 {baseline.revision}<br />原目标 {baseline.username}@{baseline.host}:{baseline.port}<br />原主机指纹 {baseline.host_key_fingerprint}</Typography.Text>}
        {mode === 'verify' ? null : mode === 'delete' ? <>
          <div style={{ padding: '10px 12px', borderRadius: 8, background: 'var(--oh-err-soft)', border: '1px solid var(--oh-err)', fontSize: 12.5 }}>
            <strong>只删除主控登记及其保存的凭据，不删除远端数据。</strong> 删除后不能继续使用这条连接配置，需要重新登记；没有向远端发送命令。
          </div>
          <Input aria-label="确认删除配置完整 ID" autoComplete="off" value={typedId} disabled={busy || uncertain} onChange={event => { setTypedId(event.target.value); setAck(false) }} placeholder="输入完整配置 ID" />
        </> : <>
          <Input aria-label="SSH 配置名称" autoComplete="off" placeholder="名称" value={input.name} disabled={busy || uncertain} onChange={event => change('name', event.target.value)} />
          <Input aria-label="SSH 主机地址" autoComplete="off" placeholder="主机地址" value={input.host} disabled={busy || uncertain} onChange={event => change('host', event.target.value)} />
          <Typography.Text style={{ overflowWrap: 'anywhere' }}>确认保存的规范主机地址：{canonicalHost || '地址格式尚未有效'}（DNS 转小写，IPv6 采用规范压缩形式；不进行 DNS 查询或连接）</Typography.Text>
          <label>端口 <InputNumber aria-label="SSH 端口" min={1} max={65535} value={input.port} disabled={busy || uncertain} onChange={value => change('port', value ?? 0)} /></label>
          <Input aria-label="SSH 用户名" autoComplete="off" placeholder="用户名" value={input.username} disabled={busy || uncertain} onChange={event => change('username', event.target.value)} />
          <Select aria-label="SSH 认证类型" value={input.auth_type} disabled={busy || uncertain} options={[{ value: 'password', label: '密码' }, { value: 'private_key', label: '未加密 Ed25519 私钥' }]} onChange={value => change('auth_type', value)} />
          <Input.TextArea aria-label="可信主机 Ed25519 公钥" autoComplete="off" rows={3} placeholder="ssh-ed25519 …，从可信渠道取得" value={input.host_public_key} disabled={busy || uncertain} onChange={event => change('host_public_key', event.target.value)} />
          <Typography.Text style={{ overflowWrap: 'anywhere' }}>当前表单的主机公钥指纹：{fingerprint || '尚未取得有效 Ed25519 公钥指纹'}</Typography.Text>
          {confirmHost === true && <>
            <div>
              <StatusPill tone="warn" label="主机地址、端口或公钥有变更，需要独立核对" />
              <FieldHint>即使公钥指纹没有变化，也请通过可信的独立渠道核对它与保存后的主机地址和端口。这里不会连接主机验证。</FieldHint>
            </div>
            <Input aria-label="确认保存后的主机公钥指纹" autoComplete="off" value={pinConfirmation} disabled={busy || uncertain || !fingerprint} onChange={event => { setPinConfirmation(event.target.value); setAck(false) }} placeholder="输入完整的 SHA256 指纹" />
          </>}
          {mode === 'edit' && <Select aria-label="凭据处理方式" value={credentialAction} disabled={busy || uncertain} options={[{ value: 'keep', label: '保留已保存凭据', disabled: !keepAllowed }, { value: 'replace', label: '替换凭据' }]} onChange={value => { setCredentialAction(value); setCredential(''); clearConfirmation() }} />}
          {(mode === 'create' || credentialAction === 'replace') && <>
            <FieldHint>凭据仅手动输入，不读取本机凭据或文件。密码最多 1024 UTF-8 字节；私钥仅未加密 Ed25519，最多 16 KiB。不回显、不写浏览器持久存储。</FieldHint>
            {input.auth_type === 'password' ? <Input.Password aria-label="新 SSH 密码" autoComplete="new-password" visibilityToggle={false} value={credential} disabled={busy || uncertain} onChange={event => { setCredential(event.target.value); clearConfirmation() }} /> : <Input.TextArea aria-label="新 Ed25519 私钥" autoComplete="off" spellCheck={false} rows={5} value={credential} disabled={busy || uncertain} onChange={event => { setCredential(event.target.value); clearConfirmation() }} />}
          </>}
        </>}
        <Checkbox checked={ack} disabled={busy || uncertain || (mode !== 'create' && !baseline)} onChange={event => setAck(event.target.checked)}>{mode === 'verify' ? '我授权使用此版本保存的私钥，对上述回环目标认证一次并断开' : mode === 'delete' ? '我确认删除上述精确主控连接配置及保存凭据，远端数据不变' : '我确认目标与可信主机公钥，并授权仅保存上述连接配置及所选凭据变更，不发起远端连接'}</Checkbox>
      </Flex>
    </Modal>
  </Flex>
}
