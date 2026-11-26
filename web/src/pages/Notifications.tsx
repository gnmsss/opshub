import { useEffect, useRef, useState } from 'react'
import { App, Button, Checkbox, Flex, Input, InputNumber, Modal, Select, Table, Tooltip, Typography } from 'antd'
import { SendOutlined } from '@ant-design/icons'
import dayjs from 'dayjs'
import { checkNotificationDraftReadiness, isNotificationDraftConflict, notificationDraftNextRevision, notificationDraftsApi, summarizeNotificationDraftReadiness, validateNotificationConfig, validateNotificationName, type Provider } from '../notificationDrafts.mjs'
import { wave2Api } from '../services/wave2Api'
import FieldHint from '../components/common/FieldHint'
import IncidentBanner from '../components/common/IncidentBanner'
import StatusPill from '../components/common/StatusPill'
import NotificationTestPanel from '../components/NotificationTestPanel'

type Channel = Awaited<ReturnType<typeof notificationDraftsApi.get>>
type ProviderId = 'smtp' | 'aliyun_sms' | 'tencent_sms' | 'wecom' | 'feishu' | 'dingtalk' | 'telegram'
const labels: Record<ProviderId, string> = { smtp: '邮件 SMTP', aliyun_sms: '阿里云短信', tencent_sms: '腾讯云短信', wecom: '企业微信', feishu: '飞书', dingtalk: '钉钉', telegram: 'Telegram' }
type Readiness = ReturnType<typeof checkNotificationDraftReadiness>
const readinessHelp: Record<Readiness['reason'], string> = {
  syntax_only: '当前配置字段符合本地格式和适配限制。未验证凭据、连接、发送许可、平台受理或送达。',
  draft_fields: '请核对必填项、各字段长度和格式；短信键值参数的名称不能留空或重复。',
  smtp_transport: '如需符合本地 SMTP 适配限制，请选择隐式 TLS 并填写端口 465。其他配置仍可只保存为草稿。',
  smtp_host: '请填写小写 ASCII DNS 主机名，不填写 IP 或网址。这里不检查公网解析或部署允许列表。',
  smtp_mailboxes: '发件和每个收件地址均使用不带显示名的 ASCII 裸邮箱，单地址最多 254 字节；收件地址每行一个。',
  smtp_auth_size: '请核对用户名和密码，两者合计最多 370 个 UTF-8 字节，避免超过本地 AUTH PLAIN 命令长度限制。',
  sms_key_id: 'AccessKey ID 或 Secret ID 必须为 1–128 个 ASCII 字母或数字；不要把密钥填入 ID 字段。',
  telegram_chat_range: '请填写非零数字 chat ID（不填 @username），绝对值不能超过 4503599627370495。',
}

// A write with an unknown receipt stays locked across route remounts in this page session.
// No configuration or credential is retained in this latch or browser storage.
let draftWriteUncertain = false

interface NotificationsPageProps {
  embedded?: boolean
  onChannelsChange?: () => void
}

export default function NotificationsPage({ embedded = false, onChannelsChange }: NotificationsPageProps = {}) {
  const { message } = App.useApp()
  const [providers, setProviders] = useState<Provider[]>([])
  const [providerError, setProviderError] = useState('')
  const [rows, setRows] = useState<Channel[]>([])
  const [loaded, setLoaded] = useState(false)
  const [listError, setListError] = useState('')
  const [testingId, setTestingId] = useState<string | null>(null)
  const [testFeedback, setTestFeedback] = useState<{ ok: boolean; text: string } | null>(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [open, setOpen] = useState(false)
  const [mode, setMode] = useState<'create' | 'edit' | 'delete'>('create')
  const [baseline, setBaseline] = useState<Channel | null>(null)
  const [provider, setProvider] = useState<ProviderId>('smtp')
  const [name, setName] = useState('')
  const [action, setAction] = useState<'keep' | 'replace'>('keep')
  const [fields, setFields] = useState<Record<string, string | number>>({})
  const [pairs, setPairs] = useState<{ name: string; value: string }[]>([])
  const [ack, setAck] = useState(false)
  const [typed, setTyped] = useState('')
  const [busy, setBusy] = useState(false)
  const [readiness, setReadiness] = useState<Readiness | null>(null)
  const [uncertain, setUncertain] = useState(draftWriteUncertain)
  const alive = useRef(true), gate = useRef(false), epoch = useRef(0)
  const listController = useRef<AbortController | null>(null), controller = useRef<AbortController | null>(null)
  const clearSecrets = () => { setFields({}); setPairs([]); setReadiness(null) }
  const clearConfirmation = () => { setAck(false); setTyped(''); setReadiness(null) }
  const load = async () => {
    const c = new AbortController()
    listController.current?.abort(); listController.current = c
    setLoaded(false); setListError(''); setReadiness(null)
    try {
      const result = await notificationDraftsApi.list(c.signal)
      if (alive.current && listController.current === c && !c.signal.aborted) { setRows(result); setLoaded(true) }
    } catch {
      if (alive.current && listController.current === c && !c.signal.aborted) setListError('草稿列表未读取，不能视为没有配置；旧行仅供参考，暂不允许新修改。')
    }
  }
  useEffect(() => {
    alive.current = true; void load()
    const providerController = new AbortController()
    void notificationDraftsApi.providers(providerController.signal).then(value => { if (alive.current && !providerController.signal.aborted) { setProviders(value); setProviderError('') } }).catch(() => { if (alive.current && !providerController.signal.aborted) setProviderError('提供方能力清单未确认，暂不能新建；已有草稿仍可独立读取或删除。') })
    return () => { providerController.abort(); alive.current = false; epoch.current++; listController.current?.abort(); controller.current?.abort() }
  }, [])

  const create = () => {
    if (gate.current || draftWriteUncertain || !loaded || providers.length !== 7) return
    epoch.current++; setBaseline(null); setMode('create'); setProvider('smtp'); setName('')
    setAction('replace'); clearSecrets(); clearConfirmation(); setError(''); setOpen(true)
  }
  const edit = async (row: Channel, nextMode: 'edit' | 'delete') => {
    if (gate.current || draftWriteUncertain || !loaded) return
    gate.current = true; setBusy(true); setBaseline(null); setMode(nextMode); setOpen(true)
    clearSecrets(); clearConfirmation(); setError('')
    const generation = ++epoch.current, c = new AbortController(); controller.current = c
    try {
      const current = await notificationDraftsApi.get(row.id, c.signal)
      if (!alive.current || epoch.current !== generation || c.signal.aborted) return
      setBaseline(current); setName(current.name); setProvider(current.provider as ProviderId); setAction('keep')
    } catch {
      if (alive.current && epoch.current === generation) setError('未取得当前草稿版本，不能使用旧列表作为编辑或删除依据。')
    } finally {
      if (alive.current && epoch.current === generation) { gate.current = false; setBusy(false) }
    }
  }
  const close = () => {
    if (busy) return
    epoch.current++; controller.current?.abort(); setOpen(false); clearSecrets(); clearConfirmation(); setBaseline(null); setName('')
  }
  const field = (key: string, value: string | number) => { setFields(old => ({ ...old, [key]: value })); clearConfirmation() }
  const lines = (key: string) => String(fields[key] ?? '').split('\n').map(value => value.trim()).filter(Boolean)
  const text = (key: string) => String(fields[key] ?? '')
  const config = (): Record<string, unknown> => {
    switch (provider) {
      case 'smtp': return { host: text('host'), port: Number(fields.port ?? 465), tls_mode: text('tls_mode') || 'implicit', username: text('username'), password: text('password'), from: text('from'), to: lines('to') }
      case 'aliyun_sms': {
        const params: Record<string, string> = Object.create(null)
        for (const pair of pairs) { if (!pair.name || Object.hasOwn(params, pair.name)) throw Error(); params[pair.name] = pair.value }
        return { access_key_id: text('access_key_id'), access_key_secret: text('access_key_secret'), sign_name: text('sign_name'), template_code: text('template_code'), phone_numbers: lines('phone_numbers'), template_params: params }
      }
      case 'tencent_sms': return { secret_id: text('secret_id'), secret_key: text('secret_key'), sdk_app_id: text('sdk_app_id'), sign_name: text('sign_name'), template_id: text('template_id'), region: text('region'), phone_numbers: lines('phone_numbers'), template_params: text('template_params') === '' ? [] : text('template_params').split('\n') }
      case 'wecom': return { webhook_key: text('webhook_key') }
      case 'feishu': return { webhook_token: text('webhook_token'), signing_secret: text('signing_secret') }
      case 'dingtalk': return { access_token: text('access_token'), signing_secret: text('signing_secret') }
      case 'telegram': return { bot_token: text('bot_token'), chat_id: text('chat_id') }
    }
  }
  const checkingCurrentForm = open && loaded && !busy && !uncertain &&
    (mode === 'create' || mode === 'edit' && baseline !== null && action === 'replace')
  const checkFormReadiness = () => {
    if (!checkingCurrentForm || gate.current || draftWriteUncertain) return
    try {
      setReadiness(checkNotificationDraftReadiness(provider, config()))
    } catch {
      setReadiness({ state: 'needs_correction', reason: 'draft_fields' })
    }
  }
  const readinessRows = summarizeNotificationDraftReadiness(rows, loaded)
  const nextRevision = mode === 'edit' ? notificationDraftNextRevision(baseline) : null
  const canConfirm = loaded && !busy && !uncertain && ack && !!name.trim() &&
    (mode === 'create' || mode === 'edit' && nextRevision !== null || mode === 'delete' && baseline !== null && typed === baseline.id)
  const submit = async () => {
    if (gate.current || draftWriteUncertain || !canConfirm) return
    let nextConfig: Record<string, unknown> | undefined
    try {
      validateNotificationName(name)
      if (mode !== 'delete' && (mode === 'create' || action === 'replace')) nextConfig = validateNotificationConfig(provider, config())
    } catch { setError('名称或整套配置不符合草稿字段要求。请检查必填项、长度、邮箱/手机号及参数格式；尚未派发请求，可以修改后重新确认。'); return }
    gate.current = true; setBusy(true); draftWriteUncertain = true; setUncertain(true)
    clearSecrets(); clearConfirmation(); setError('')
    const generation = ++epoch.current, c = new AbortController(); controller.current = c
    try {
      const saved = mode === 'delete' ? await notificationDraftsApi.remove(baseline!, c.signal)
        : mode === 'create' ? await notificationDraftsApi.create({ name, provider, config: nextConfig! }, c.signal)
        : await notificationDraftsApi.update(baseline!, { name, config_action: action, ...(action === 'replace' ? { config: nextConfig! } : {}) }, c.signal)
      if (!alive.current || generation !== epoch.current || c.signal.aborted) return
      draftWriteUncertain = false; setUncertain(false); setOpen(false); setBaseline(null); setName('')
      setNotice(saved
        ? `通知草稿版本 ${saved.revision} 已保存，仍未启用。本次保存没有发送消息或验证码。${mode === 'edit' ? ' 如有固定到旧版本的手动测试授权，请先重新核对授权。' : ''}`
        : '已删除这条主控通知草稿，没有撤销第三方平台账号或凭据。')
      void load()
      onChannelsChange?.()
    } catch (err) {
      if (!alive.current || generation !== epoch.current || c.signal.aborted) return
      if (isNotificationDraftConflict(err)) {
        // Exact controller response confirms neither edit nor delete applied.
        // Discard the old revision and require a new explicit selection.
        draftWriteUncertain = false; setUncertain(false); setOpen(false); setBaseline(null); setName('')
        setNotice('草稿版本已变化，本次没有修改。请从重新读取的列表重新打开草稿并核对；未自动重试。')
        void load()
      } else {
        setError('提交未确认或配置校验未通过。不能判断是否保存；本页保持只读，不自动重发。敏感输入已清空，请重新读取草稿核对。')
      }
    } finally {
      if (nextConfig) for (const key of Object.keys(nextConfig)) delete nextConfig[key]
      if (alive.current && generation === epoch.current) { gate.current = false; setBusy(false) }
    }
  }
  const input = (key: string, label: string, secret = false, multiline = false) => <label key={key} style={{ display: 'block' }}>{label}{multiline ? <Input.TextArea aria-label={label} autoComplete="off" spellCheck={false} rows={3} value={text(key)} disabled={busy || uncertain} onChange={event => field(key, event.target.value)} /> : secret ? <Input.Password aria-label={label} autoComplete="new-password" visibilityToggle={false} value={text(key)} disabled={busy || uncertain} onChange={event => field(key, event.target.value)} /> : <Input aria-label={label} autoComplete="off" value={text(key)} disabled={busy || uncertain} onChange={event => field(key, event.target.value)} />}</label>

  const sendOneClickTest = async (row: Channel) => {
    setTestingId(row.id)
    setTestFeedback(null)
    try {
      const res = await wave2Api.sendDirectChannelTest(row.id)
      if (res.ok) {
        const text = `渠道「${row.name}」一键测试发送成功`
        message.success(text)
        setTestFeedback({ ok: true, text })
      } else {
        const text = `渠道「${row.name}」发送失败：${res.error || res.last_test_error || '提供方返回错误'}`
        message.error(text)
        setTestFeedback({ ok: false, text })
      }
      void load()
    } catch (e) {
      const text = `渠道「${row.name}」测试请求异常：${(e as Error).message}`
      setTestFeedback({ ok: false, text })
    } finally {
      setTestingId(null)
    }
  }

  return <Flex vertical gap={16}>
    <NotificationTestPanel />
    <Flex justify="space-between" align="center" wrap="wrap" gap={8}>
      <Flex align="center" gap={8} wrap="wrap">
        {embedded ? (
          <Typography.Text strong style={{ fontSize: 14 }}>通知渠道配置（7 大提供方）</Typography.Text>
        ) : (
          <Typography.Title level={4} style={{ margin: 0 }}>通知渠道配置（7 大提供方）</Typography.Title>
        )}
        <StatusPill
          tone="brand"
          label="仅保存草稿 · 未自动触发"
          tooltip="请仅通过可信 HTTPS 主控提交凭据。此处保存渠道配置草稿；实际发送测试请使用上方手动测试面板。"
        />
      </Flex>
      <Flex gap={8} wrap>
        <Button disabled={busy} onClick={() => void load()}>刷新渠道</Button>
        <Button type="primary" disabled={busy || uncertain || !loaded || providers.length !== 7} onClick={create}>新建通知渠道</Button>
      </Flex>
    </Flex>
    <section aria-labelledby="draft-readiness-title">
      <Flex gap={8} wrap="wrap" align="center" id="draft-readiness-title">
        {readinessRows.map(item => {
          const registered = providers.find(entry => entry.id === item.provider)
          const configured = item.state === 'saved_disabled'
          const tip = registered ? (registered.adapter_implemented ? '适配器已实现' : '适配器尚未实现') : '适配器状态未确认'
          return (
            <StatusPill
              key={item.provider}
              tone={configured ? 'ok' : item.state === 'not_checked' ? 'warn' : 'neutral'}
              label={`${labels[item.provider]}${configured ? ` (${item.count})` : ''}`}
              tooltip={`${tip} · ${item.state === 'not_checked' ? '列表未确认' : configured ? `已保存 ${item.count} 份配置` : '尚未配置'}`}
            />
          )
        })}
      </Flex>
      <FieldHint>支持 7 类通知提供方配置；保存配置不会立即外发消息或验证码。</FieldHint>
    </section>
    {(() => {
      const draftIssues: string[] = []
      if (uncertain) draftIssues.push('有一次提交未确认，本页禁止重复写入（切换页面再返回不会解除此页会话锁，重新读取仅用于核对）')
      if (providerError) draftIssues.push(providerError)
      if (listError) draftIssues.push(listError)
      return draftIssues.length > 0 ? <IncidentBanner severity="warning" title={draftIssues.join('；')} dismissible={false} /> : null
    })()}
    {notice && (
      <div>
        <StatusPill tone="ok" label={notice} />
      </div>
    )}
    {testFeedback && (
      <IncidentBanner
        severity={testFeedback.ok ? 'success' : 'error'}
        title={testFeedback.text}
        dismissible={false}
      />
    )}
    <Table<Channel> rowKey="id" dataSource={rows} pagination={{ pageSize: 20, showSizeChanger: false }} scroll={{ x: 860 }} locale={{ emptyText: loaded ? '没有已登记的通知草稿' : '草稿列表尚未确认' }} columns={[
      { title: '名称 / ID', render: (_, row) => <Typography.Text style={{ overflowWrap: 'anywhere' }}>{row.name}<br /><span className="oh-mono" style={{ fontSize: 11.5, color: 'var(--oh-text-muted)' }}>{row.id}</span></Typography.Text> },
      { title: '提供方', render: (_, row) => labels[row.provider as ProviderId] },
      {
        title: '最近一键测试',
        key: 'lastTest',
        width: 195,
        render: (_, row) => {
          const st = (row as { last_test_status?: string }).last_test_status
          const at = (row as { last_test_at?: number }).last_test_at
          const err = (row as { last_test_error?: string }).last_test_error
          if (!st) return <StatusPill tone="neutral" dot={false} label="未测试" />
          return (
            <Flex vertical gap={2}>
              <Tooltip title={err || undefined}>
                <span>
                  <StatusPill tone={st === 'ok' ? 'ok' : 'err'} label={st === 'ok' ? '测试送达' : '发送失败'} />
                </span>
              </Tooltip>
              {at ? (
                <span className="oh-mono oh-tabular" style={{ fontSize: 11, color: 'var(--oh-text-muted)' }}>
                  {dayjs.unix(at).format('MM-DD HH:mm:ss')}
                </span>
              ) : null}
            </Flex>
          )
        },
      },
      { title: '版本', dataIndex: 'revision', width: 70, render: (v: number) => <span className="oh-tabular">r{v}</span> },
      {
        title: '操作',
        width: 280,
        render: (_, row) => (
          <Flex gap={6} wrap="wrap">
            <Button
              size="small"
              type="primary"
              ghost
              icon={<SendOutlined />}
              loading={testingId === row.id}
              disabled={busy || !loaded}
              onClick={() => void sendOneClickTest(row)}
            >
              发送测试消息
            </Button>
            <Button size="small" disabled={busy || uncertain || !loaded} onClick={() => void edit(row, 'edit')}>编辑</Button>
            <Button size="small" danger disabled={busy || uncertain || !loaded} onClick={() => void edit(row, 'delete')}>删除</Button>
          </Flex>
        ),
      },
    ]} />
    <Modal open={open} width={780} title={mode === 'create' ? '新建未启用通知草稿' : mode === 'edit' ? '编辑未启用通知草稿' : '删除通知草稿'} onCancel={close} closable={!busy} keyboard={!busy} mask={{ closable: !busy }} destroyOnHidden footer={<Flex justify="end" gap={8}><Button disabled={busy} onClick={close}>关闭</Button><Button type="primary" danger={mode === 'delete'} disabled={!canConfirm} onClick={() => void submit()}>{mode === 'delete' ? '确认删除草稿' : '确认仅保存草稿'}</Button></Flex>}>
      <Flex vertical gap={12}>
        {error && <IncidentBanner severity="warning" title={error} dismissible={false} />}
        {baseline && <Typography.Text style={{ overflowWrap: 'anywhere' }}>草稿 {baseline.id} · 当前版本 {baseline.revision} · {labels[baseline.provider as ProviderId]}<br />配置内容不回读，不能从此页面查看已保存令牌、密码或接收人。</Typography.Text>}
        {mode === 'edit' && baseline && (nextRevision !== null
          ? <div style={{ padding: '8px 12px', borderRadius: 8, background: 'var(--oh-bg-subtle)', border: '1px solid var(--oh-border)' }}>
              <StatusPill tone="warn" label={`确认保存将更新版本 ${baseline.revision} → ${nextRevision}`} />
              <FieldHint>即使只改名称并保留原配置，也会生成新版本。如果手动测试授权固定到旧版本，旧授权不会自动沿用到新版本。此次保存不发送通知。</FieldHint>
            </div>
          : <IncidentBanner severity="warning" title="当前草稿已达版本上限，不能编辑" dismissible={false} />)}
        {mode === 'delete' ? <>
          <div style={{ padding: '10px 12px', borderRadius: 8, background: 'var(--oh-err-soft)', border: '1px solid var(--oh-err)', fontSize: 12.5 }}>
            只删除主控草稿，不撤销第三方凭据。
          </div>
          <Input aria-label="确认删除草稿 ID" autoComplete="off" placeholder="输入完整草稿 ID" value={typed} disabled={busy || uncertain} onChange={event => { setTyped(event.target.value); setAck(false) }} />
        </> : <>
          <Input aria-label="草稿名称" autoComplete="off" placeholder="草稿名称" value={name} disabled={busy || uncertain} onChange={event => { setName(event.target.value); clearConfirmation() }} />
          <Select aria-label="通知提供方" value={provider} disabled={busy || uncertain || mode !== 'create'} options={providers.map(item => ({ value: item.id, label: labels[item.id] }))} onChange={value => { setProvider(value); clearSecrets(); clearConfirmation() }} />
          {mode === 'edit' && <Select aria-label="配置处理方式" value={action} disabled={busy || uncertain} options={[{ value: 'keep', label: '保留原配置，仅改名称（生成新版本）' }, { value: 'replace', label: '整套替换配置（必须重新填写）' }]} onChange={value => { setAction(value); clearSecrets(); clearConfirmation() }} />}
          {(mode === 'create' || action === 'replace') && <>
            <FieldHint>整套手工填写，只保存到主控：配置不回显、不写浏览器持久存储，提交或关闭后清空；仅接收所列字段，不验证凭据有效性。</FieldHint>
            {provider === 'smtp' && <><FieldHint>SMTP 适配器仅支持隐式 TLS 465 与 AUTH PLAIN（须匹配部署公网 DNS 白名单，不接受 IP/内网目标）；其他参数可存草稿但不可发送。</FieldHint>{input('host', 'SMTP 主机名')}<label>SMTP 端口<InputNumber aria-label="SMTP 端口" min={1} max={65535} value={Number(fields.port ?? 465)} disabled={busy || uncertain} onChange={value => field('port', value ?? 0)} /></label><Select aria-label="SMTP TLS 模式" value={text('tls_mode') || 'implicit'} disabled={busy || uncertain} options={[{ value: 'implicit', label: '隐式 TLS' }, { value: 'starttls', label: 'STARTTLS' }]} onChange={value => field('tls_mode', value)} />{input('username', 'SMTP 用户名')}{input('password', 'SMTP 密码', true)}<Typography.Text>邮箱只接受简单 ASCII 裸邮箱，不接受显示名格式。</Typography.Text>{input('from', '发件邮箱')}{input('to', '收件邮箱（每行一个）', false, true)}</>}
            {provider === 'aliyun_sms' && <>{input('access_key_id', '阿里云 AccessKey ID', true)}{input('access_key_secret', '阿里云 AccessKey Secret', true)}{input('sign_name', '阿里云短信签名')}{input('template_code', '阿里云模板编号')}{input('phone_numbers', '阿里云接收手机号（每行一个）', false, true)}<Typography.Text>模板参数（键值表，不接受 JSON）</Typography.Text>{pairs.map((pair, index) => <Flex key={index} gap={8} wrap><Input aria-label={`参数名 ${index + 1}`} autoComplete="off" value={pair.name} disabled={busy || uncertain} onChange={event => { setPairs(old => old.map((item, n) => n === index ? { ...item, name: event.target.value } : item)); clearConfirmation() }} /><Input aria-label={`参数值 ${index + 1}`} autoComplete="off" value={pair.value} disabled={busy || uncertain} onChange={event => { setPairs(old => old.map((item, n) => n === index ? { ...item, value: event.target.value } : item)); clearConfirmation() }} /><Button disabled={busy || uncertain} onClick={() => { setPairs(old => old.filter((_, n) => n !== index)); clearConfirmation() }}>移除此参数</Button></Flex>)}<Button disabled={busy || uncertain || pairs.length >= 10} onClick={() => { setPairs(old => [...old, { name: '', value: '' }]); clearConfirmation() }}>添加键值参数</Button></>}
            {provider === 'tencent_sms' && <>{input('secret_id', '腾讯云 Secret ID', true)}{input('secret_key', '腾讯云 Secret Key', true)}{input('sdk_app_id', '腾讯云 SDK App ID')}{input('sign_name', '腾讯云短信签名')}{input('template_id', '腾讯云模板编号')}<Select aria-label="腾讯云地域" placeholder="选择腾讯云地域" value={text('region') || undefined} disabled={busy || uncertain} options={['ap-guangzhou', 'ap-beijing', 'ap-nanjing'].map(value => ({ value, label: value }))} onChange={value => field('region', value)} />{input('phone_numbers', '腾讯云接收手机号（每行一个）', false, true)}{input('template_params', '腾讯云有序模板参数（每行一个）', false, true)}</>}
            {provider === 'wecom' && input('webhook_key', '企业微信 Webhook key（非完整 URL）', true)}
            {provider === 'feishu' && <>{input('webhook_token', '飞书 Webhook token（非完整 URL）', true)}{input('signing_secret', '飞书签名密钥', true)}</>}
            {provider === 'dingtalk' && <><FieldHint>仅兼容已有有效自定义 Webhook（不支持企业应用机器人）；保存草稿不验证 Webhook 有效性。</FieldHint>{input('access_token', '钉钉 access token（非完整 URL）', true)}{input('signing_secret', '钉钉签名密钥', true)}</>}
            {provider === 'telegram' && <><FieldHint>仅支持绝对值不超过 4503599627370495 的非零数字 chat ID（不支持 @username、话题线程或商务消息），关闭链接预览。</FieldHint>{input('bot_token', 'Telegram Bot token', true)}{input('chat_id', 'Telegram chat ID（按字符串填写）')}</>}
            <Flex vertical gap={6} align="start">
              <Button htmlType="button" disabled={!checkingCurrentForm} onClick={checkFormReadiness}>仅检查当前表单</Button>
              <Typography.Text type="secondary">只检查当前填写的配置字段，不读取保存内容、不验证凭据，不连接或发送。</Typography.Text>
              {checkingCurrentForm && readiness && (
                <div role="status" style={{ padding: '8px 12px', borderRadius: 8, background: 'var(--oh-bg-subtle)', border: '1px solid var(--oh-border)', width: '100%' }}>
                  <StatusPill
                    tone={readiness.state === 'local_ready' ? 'ok' : 'warn'}
                    label={readiness.state === 'local_ready' ? '本地格式检查通过，不代表可用' : '当前表单未满足本地检查'}
                  />
                  <FieldHint>{readinessHelp[readiness.reason]}</FieldHint>
                </div>
              )}
            </Flex>
          </>}
        </>}
        <Checkbox checked={ack} disabled={busy || uncertain || mode !== 'create' && !baseline} onChange={event => { setAck(event.target.checked); setReadiness(null) }}>{mode === 'delete' ? '我确认删除上述精确主控通知草稿' : '我授权仅保存上述未启用草稿及本次填写的配置，不发送、不测试、不启用任何通知'}</Checkbox>
      </Flex>
    </Modal>
  </Flex>
}
