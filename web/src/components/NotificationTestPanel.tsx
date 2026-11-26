import { useEffect, useRef, useState } from 'react'
import { Button, Checkbox, Flex, Input, Modal, Popconfirm, Table, Typography } from 'antd'
import { FIXED_TEST_TEXT, FIXED_TEST_SUBJECT, canReadSMSReceipt, notificationTestsApi, type SMSReceiptState, type TestCapability, type TestPreview, type TestReadRecord, type TestRecord } from '../notificationTests.mjs'
import FieldHint from './common/FieldHint'
import IncidentBanner from './common/IncidentBanner'
import StatusPill from './common/StatusPill'

// Conservative page-session latch: unrelated history never clears uncertain writes.
let testWriteUncertain = false
const statuses = { prepared: '待当次确认，尚未派发', sending: '派发中，结果未确认', accepted: '平台已接受，不代表送达或已读', rejected: '平台拒绝', unknown: '结果未知，不可重试', not_attempted: '未尝试发送' }
const providerLabels = { wecom: '企业微信', feishu: '飞书', dingtalk: '钉钉', telegram: 'Telegram', smtp: 'SMTP 邮件', aliyun_sms: '阿里云短信', tencent_sms: '腾讯云短信' }
const isSMS = (provider: TestRecord['provider']) => provider === 'aliyun_sms' || provider === 'tencent_sms'
const smsScope = '仅向已存储的单个手机号发送部署批准的签名、模板及固定测试参数，不是通用测试正文。未读取平台真实模板内容，也不证明模板已获平台审核；请独立核对部署批准内容与目标。可能产生短信费用，平台接受不代表送达。不能在此修改号码、模板或参数。'
const smtpScope = '仅一个固定收件人，implicit TLS 465、AUTH PLAIN，须匹配部署独立授权的 DNS 主机白名单；草稿不能自授。能力检查和预览不查询 DNS 或连接邮件服务，不证明地址有效。确认发送后，邮件服务会接收发件/收件地址、固定主题正文及路由信息，可能产生外部服务费用；服务接受不代表收件人收到。'
const dingTalkScope = '仅兼容已有有效自定义 Webhook，是否可新建以钉钉实际开放状态为准；不支持企业应用机器人。'
const telegramScope = '仅固定非零数字 chat ID，绝对值不超过 4503599627370495（52 位）；不支持 @username、topic/thread 或 business 消息。固定纯文本、不解析格式、禁用链接预览。保存草稿不代表可构造或可发送；目标描述是部署声明，不是平台身份验证。'
const providerEvidence = { not_recorded: '未记录可确认的平台结果', accepted: '平台已接受，不代表送达或已读', rejected: '平台已拒绝', unknown: '结果未知，不可据此重试' }
const smsReceiptLabels: Record<SMSReceiptState | 'error', string> = {
  unsupported: '此记录不支持送达查询。',
  expired: '已超过本地证据的查询期限，无法确认送达。',
  limited: '当前查询受限，没有取得新的送达证据。',
  unconfirmed: '未取得可确认的送达回执，不代表送达失败。',
  provider_processing: '短信平台报告仍在处理，不代表送达。',
  provider_reported_delivered: '短信平台报告已送达，不代表收件人已读。',
  provider_reported_failed: '短信平台报告未送达，本操作不会重发。',
  error: '本次查询未确认，可能是权限、连接或记录发生变化。本页不会自动重查或重发。',
}
type AttemptDetail = { kind: 'loading' | 'error' } | { kind: 'read'; record: TestReadRecord; request: AbortController }
const timeLabel = (seconds: number) => {
  const date = new Date(seconds * 1000)
  return Number.isFinite(date.getTime()) ? date.toLocaleString() : '时间无法显示'
}
function AttemptFacts({ record }: { record: TestReadRecord }) {
  const evidence = record.attempt_evidence
  const maskedRecipient = record.smtp_recipient_hint || record.sms_recipient_hint
  return <Flex vertical gap={8} style={{ overflowWrap: 'anywhere' }}>
    <dl style={{ margin: 0 }}>
      <dt>原测试记录</dt><dd>{record.id}</dd>
      <dt>记录创建时间（不等于发出时间）</dt><dd>{timeLabel(record.created_at)}</dd>
      <dt>原记录提供方</dt><dd>{providerLabels[record.provider]}</dd>
      <dt>原渠道 / 版本</dt><dd>{record.channel_id} / {record.channel_revision}</dd>
      <dt>原部署目标（声明，不是平台验证）</dt><dd>{record.target_label}{!maskedRecipient && <> / {record.target_hint}</>}</dd>
      {maskedRecipient && <><dt>原收件目标脱敏标识</dt><dd>{maskedRecipient}</dd></>}
      <dt>本地执行记录</dt>
      <dd>{evidence?.dispatch === 'local_claim_recorded'
        ? <>主控已登记这次执行占位（{timeLabel(record.started_at)}），不证明请求已经发出。</>
        : evidence ? '没有可确认的本地执行占位，不等于请求没有发出。' : '此响应未提供本地执行证据。'}</dd>
      <dt>平台结果</dt><dd>{evidence ? providerEvidence[evidence.provider_outcome] : '此响应未提供平台结果证据。'}</dd>
      <dt>送达回执</dt><dd>{evidence ? '本地记录未保存接收方送达回执，无法确认接收或已读。' : '此响应未提供送达证据，不能确认送达或未送达。'}</dd>
    </dl>
    <Typography.Text type="secondary">这是本地测试记录快照，打开详情不会查询第三方，不会补发或解除未知结果锁。</Typography.Text>
  </Flex>
}
export default function NotificationTestPanel() {
  const [cap, setCap] = useState<TestCapability | null>(null)
  const [actor, setActor] = useState<number | null>(null)
  const [capError, setCapError] = useState('')
  const [records, setRecords] = useState<TestReadRecord[]>([])
  const [historyError, setHistoryError] = useState('')
  const [next, setNext] = useState<number | null>(null)
  const [preview, setPreview] = useState<TestPreview | null>(null)
  const [result, setResult] = useState<TestRecord | null>(null)
  const [detail, setDetail] = useState<AttemptDetail | null>(null)
  const [receipt, setReceipt] = useState<SMSReceiptState | 'loading' | 'error' | null>(null)
  const [busy, setBusy] = useState(false)
  const [reading, setReading] = useState(false)
  const [uncertain, setUncertain] = useState(testWriteUncertain)
  const [ack, setAck] = useState(false)
  const [typed, setTyped] = useState('')
  const [error, setError] = useState('')
  const alive = useRef(true), epoch = useRef(0), gate = useRef(false), consumed = useRef(false)
  const control = useRef<AbortController | null>(null), historyControl = useRef<AbortController | null>(null), capControl = useRef<AbortController | null>(null)
  const detailControl = useRef<AbortController | null>(null)
  const receiptControl = useRef<AbortController | null>(null)
  const readScope = useRef<{ actor: number; authorized: boolean } | null>(null)
  const historyActor = useRef<number | null>(null)
  const clearReceipt = () => { receiptControl.current?.abort(); receiptControl.current = null; setReceipt(null) }
  const clearDetail = () => { clearReceipt(); detailControl.current?.abort(); detailControl.current = null; setDetail(null) }
  const invalidateHistory = () => {
    historyControl.current?.abort(); historyControl.current = null; historyActor.current = null
    clearDetail(); setRecords([]); setNext(null); setReading(false); setResult(null)
  }
  const history = async (before?: number) => {
    clearDetail()
    const c = new AbortController(); historyControl.current?.abort(); historyControl.current = c; setReading(true); setHistoryError('')
    try {
      const page = await notificationTestsApi.list(before, c.signal)
      if (alive.current && historyControl.current === c && !c.signal.aborted) {
        const who = readScope.current, owner = page.records[0]?.actor_id ?? null
        if (who && !who.authorized || owner !== null && (who && owner !== who.actor || page.records.some(record => record.actor_id !== owner))) throw Error('history ownership mismatch')
        historyActor.current = owner; setRecords(page.records); setNext(page.next_before)
      }
    } catch { if (alive.current && historyControl.current === c && !c.signal.aborted) { historyActor.current = null; clearDetail(); setRecords([]); setHistoryError('测试记录未读取，不能视为没有派发。'); setNext(null) } }
    finally { if (alive.current && historyControl.current === c) setReading(false) }
  }
  const capability = async () => {
    clearDetail()
    const c = new AbortController(); capControl.current?.abort(); capControl.current = c; setCap(null); setActor(null); setCapError('')
    try {
      const [current, who] = await Promise.all([notificationTestsApi.capability(c.signal), notificationTestsApi.actor(c.signal)])
      if (alive.current && capControl.current === c && !c.signal.aborted) {
        const old = readScope.current
        readScope.current = { actor: who, authorized: current.authorized }
        if (!current.authorized || old && old.actor !== who || historyActor.current !== null && historyActor.current !== who) invalidateHistory()
        setCap(current); setActor(who)
      }
    } catch { if (alive.current && capControl.current === c && !c.signal.aborted) setCapError('测试授权未确认，禁止预览或发送；历史可独立读取。') }
  }
  useEffect(() => {
    alive.current = true; void capability(); void history()
    return () => { alive.current = false; epoch.current++; control.current?.abort(); capControl.current?.abort(); historyControl.current?.abort(); detailControl.current?.abort(); detailControl.current = null; receiptControl.current?.abort(); receiptControl.current = null }
  }, [])
  const startPreview = async () => {
    if (gate.current || testWriteUncertain || !cap?.available || !actor) return
    clearDetail()
    gate.current = true; setBusy(true); setError(''); setAck(false); setTyped(''); consumed.current = false
    const c = new AbortController(), generation = ++epoch.current; control.current = c
    testWriteUncertain = true; setUncertain(true)
    try {
      const p = await notificationTestsApi.preview(cap, actor, c.signal)
      if (!alive.current || epoch.current !== generation || c.signal.aborted) return
      setPreview(p); setResult(p.record); testWriteUncertain = false; setUncertain(false); void history()
    } catch { if (alive.current && epoch.current === generation) setError('预览登记未确认，本页不自动创建新预览。请只读核对记录。未调用发送接口。') }
    finally { if (alive.current && epoch.current === generation) { gate.current = false; setBusy(false) } }
  }
  const execute = async () => {
    if (gate.current || testWriteUncertain || consumed.current || !preview || !ack || typed !== preview.record.channel_id || preview.expires_at <= Date.now() / 1000) return
    const frozen = preview; consumed.current = true; gate.current = true; setBusy(true); setAck(false); setTyped(''); setPreview(null); setResult(null); setError('')
    testWriteUncertain = true; setUncertain(true)
    const c = new AbortController(), generation = ++epoch.current; control.current = c
    try {
      const record = await notificationTestsApi.execute(frozen, c.signal)
      if (!alive.current || epoch.current !== generation || c.signal.aborted) return
      setResult(record)
      if (['accepted', 'rejected', 'not_attempted'].includes(record.status)) { testWriteUncertain = false; setUncertain(false) }
      void history(); void capability()
    } catch { if (alive.current && epoch.current === generation) setError('发送回执未知，可能已经发送。不会自动重试或生成新预览，只能读取原记录。') }
    finally { frozen.confirmation_token = ''; if (alive.current && epoch.current === generation) { gate.current = false; setBusy(false) } }
  }
  const inspect = async (record: TestReadRecord) => {
    if (gate.current || reading || preview) return
    clearReceipt()
    const c = new AbortController()
    detailControl.current?.abort(); detailControl.current = c; setDetail({ kind: 'loading' })
    const currentRequest = () => alive.current && detailControl.current === c && !c.signal.aborted
    try {
      const current = await notificationTestsApi.get(record, c.signal)
      if (currentRequest()) setDetail({ kind: 'read', record: current, request: c })
    } catch {
      if (currentRequest()) setDetail({ kind: 'error' })
    }
  }
  const lookupReceipt = async (record: TestReadRecord) => {
    if (!cap || !actor || receiptControl.current || !canReadSMSReceipt(cap, actor, record) || detail?.kind !== 'read' || detail.record !== record) return
    const selected = detail.request
    if (detailControl.current !== selected || selected.signal.aborted) return
    const c = new AbortController()
    receiptControl.current = c; setReceipt('loading')
    const same = () => alive.current && detailControl.current === selected && receiptControl.current === c && !c.signal.aborted
    try {
      const state = await notificationTestsApi.smsReceipt(cap, actor, record, c.signal)
      if (same()) setReceipt(state)
    } catch { if (same()) setReceipt('error') }
    finally { if (receiptControl.current === c) receiptControl.current = null }
  }
  const close = () => { if (busy) return; if (preview) preview.confirmation_token = ''; setPreview(null); setAck(false); setTyped(''); consumed.current = true }
  const panelIssues: string[] = []
  if (capError) panelIssues.push(capError)
  if (cap?.halted) panelIssues.push('测试已暂停，无本页解除入口')
  if (uncertain) panelIssues.push('本页有未确认请求，只能只读核查，不自动重试（切换页面或读取其他成功记录均不会解除此页会话锁）')
  if (error) panelIssues.push(error)
  if (historyError) panelIssues.push(historyError)
  return <Flex vertical gap={12}>
    <Flex justify="space-between" align="center" wrap="wrap" gap={8}>
      <Flex align="center" gap={8} wrap="wrap">
        <Typography.Title level={4} style={{ margin: 0 }}>通知渠道手动实发测试</Typography.Title>
        <StatusPill
          tone={cap?.available ? 'ok' : cap?.enabled ? 'warn' : 'neutral'}
          label={cap ? `${providerLabels[cap.provider]} · ${cap.available ? '可预览发送' : cap.enabled ? '未授权或配置未就绪' : '部署测试未开启'}` : '读取测试授权中'}
          tooltip="仅向部署绑定的单个渠道发送固定测试内容，用于实发测通；平台接受不代表接收人已读。"
        />
      </Flex>
      <Flex gap={8} wrap>
        <Button size="small" disabled={busy || !!preview} onClick={() => void capability()}>重读授权</Button>
        <Button size="small" type="primary" disabled={busy || uncertain || !cap?.available || !actor || !!preview} onClick={() => void startPreview()}>发送测试消息</Button>
        <Button size="small" disabled={reading} onClick={() => void history()}>刷新记录</Button>
      </Flex>
    </Flex>
    {panelIssues.length > 0 && <IncidentBanner severity="warning" title={panelIssues.join('；')} dismissible={false} />}
    {cap && cap.authorized && (
      <Typography.Text style={{ overflowWrap: 'anywhere', fontSize: 12, color: 'var(--oh-text-secondary)' }}>
        渠道 <span className="oh-mono">{cap.channel_id}</span> (v{cap.channel_revision}) · 目标 {cap.target_label} / {cap.target_hint}
        {cap.sms_recipient_hint ? ` · 短信目标 ${cap.sms_recipient_hint}（${cap.sms_sign_name} / ${cap.sms_template_code}）` : ''}
        {cap.smtp_recipient_hint ? ` · 收件标识 ${cap.smtp_recipient_hint}` : ''}
      </Typography.Text>
    )}
    {result && (
      <div style={{ padding: '8px 12px', borderRadius: 8, background: 'var(--oh-bg-subtle)', border: '1px solid var(--oh-border)' }}>
        <StatusPill tone={result.status === 'accepted' ? 'ok' : result.status === 'rejected' || result.status === 'unknown' ? 'warn' : 'brand'} label={statuses[result.status]} />
        <FieldHint>
          <span style={{ overflowWrap: 'anywhere' }}>
            提供方 {providerLabels[result.provider]}；测试记录 {result.id}；渠道 {result.channel_id}，版本 {result.channel_revision}；目标 {result.target_label} / {result.target_hint}
          </span>
        </FieldHint>
      </div>
    )}
    <Table<TestReadRecord> rowKey="id" pagination={false} dataSource={records} scroll={{ x: 760 }} columns={[
      { title: '记录 / 渠道版本', render: (_, r) => <span style={{ overflowWrap: 'anywhere' }}>{r.id}<br />{r.channel_id} / {r.channel_revision}</span> },
      { title: '原记录提供方', render: (_, r) => providerLabels[r.provider] },
      { title: '部署声明目标', render: (_, r) => <span>{r.target_label}<br />{r.target_hint}{r.smtp_recipient_hint && <><br />冻结收件目标：{r.smtp_recipient_hint}</>}{r.sms_recipient_hint && <><br />冻结短信目标：{r.sms_recipient_hint}<br />{r.sms_sign_name} / {r.sms_template_code}<br />{r.sms_params_json}</>}{r.sms_sdk_app_id && <><br />SDKAppID {r.sms_sdk_app_id} / {r.sms_region}</>}</span> },
      { title: '最后读取状态（可能已变化）', render: (_, r) => r.attempt_evidence?.provider_outcome === 'not_recorded' && (r.status === 'accepted' || r.status === 'rejected' || r.status === 'unknown') ? providerEvidence.not_recorded : statuses[r.status] },
      { title: '核查', render: (_, r) => <Button disabled={busy || reading || !!preview} onClick={() => void inspect(r)}>查看测试证据</Button> },
    ]} />
    <Button disabled={reading || !next} onClick={() => next && void history(next)}>更早测试记录</Button>
    <Modal open={!!detail} title="原测试记录证据" onCancel={clearDetail} footer={<Button onClick={clearDetail}>关闭</Button>}>
      {detail?.kind === 'loading' && <Typography.Text role="status">正在只读核查原记录…</Typography.Text>}
      {detail?.kind === 'error' && (
        <IncidentBanner severity="warning" title="原测试记录未读取：记录或权限可能已变化，不能判断是否派发、获平台接受或送达。" dismissible={false} />
      )}
      {detail?.kind === 'read' && <Flex vertical gap={12}>
        <AttemptFacts record={detail.record} />
        {canReadSMSReceipt(cap, actor, detail.record) && <>
          <Popconfirm title="向原短信平台查询这条测试的送达状态？" description="只查原记录，不发送短信、不重发，也不会更改测试结果。" okText="确认查询" cancelText="取消" onConfirm={() => void lookupReceipt(detail.record)}>
            <Button loading={receipt === 'loading'} disabled={receipt === 'loading'}>查询短信送达状态</Button>
          </Popconfirm>
          {receipt && receipt !== 'loading' && <Typography.Text role="status">{smsReceiptLabels[receipt]}</Typography.Text>}
        </>}
      </Flex>}
    </Modal>
    <Modal open={!!preview} title={`确认向固定${preview ? providerLabels[preview.record.provider] : '群机器人'}目标发送一次测试`} style={{ top: 24 }} styles={{ body: { maxHeight: 'calc(100dvh - 180px)', overflowY: 'auto' } }} onCancel={close} footer={<Flex justify="end" gap={8}><Button disabled={busy} onClick={close}>取消，不发送</Button><Button danger type="primary" disabled={busy || uncertain || !ack || typed !== preview?.record.channel_id || !preview || preview.expires_at <= Date.now() / 1000} onClick={() => void execute()}>确认发送一次</Button></Flex>}>
      {preview && <Flex vertical gap={12}>
        <Typography.Text style={{ overflowWrap: 'anywhere' }}>提供方 {providerLabels[preview.record.provider]}；渠道 {preview.record.channel_id}；版本 {preview.record.channel_revision}；记录 {preview.record.id}<br />目标声明 {preview.record.target_label} / {preview.record.target_hint}<br />确认到期 {new Date(preview.expires_at * 1000).toLocaleString()}</Typography.Text>
        {preview.record.provider === 'smtp' && <Typography.Text>固定邮件主题：{FIXED_TEST_SUBJECT}</Typography.Text>}
        {preview.record.provider === 'smtp' && <Typography.Text>冻结单收件地址派生标识：{preview.record.smtp_recipient_hint}。此脱敏标识不是完整地址验证，请独立核对部署目标。</Typography.Text>}
        {isSMS(preview.record.provider) ? <><Typography.Text>冻结单手机号：{preview.record.sms_recipient_hint}<br />部署批准签名：{preview.record.sms_sign_name}<br />{preview.record.provider === 'tencent_sms' ? '模板 ID' : '模板代码'}：{preview.record.sms_template_code}<br />固定参数：{preview.record.sms_params_json}{preview.record.provider === 'tencent_sms' && <><br />SDKAppID：{preview.record.sms_sdk_app_id}<br />区域：{preview.record.sms_region}<br />参数严格按数组顺序传入模板，不排序、不按阿里云对象键解释。</>}</Typography.Text><FieldHint>{smsScope}</FieldHint></> : <Typography.Paragraph>{FIXED_TEST_TEXT}</Typography.Paragraph>}
        {preview.record.provider === 'dingtalk' && <FieldHint>{dingTalkScope}</FieldHint>}
        {preview.record.provider === 'telegram' && <FieldHint>{telegramScope}</FieldHint>}
        {preview.record.provider === 'smtp' && <FieldHint>{smtpScope}</FieldHint>}
        <div style={{ padding: '10px 12px', borderRadius: 8, background: 'var(--oh-warn-soft)', border: '1px solid var(--oh-warn)', fontSize: 12.5 }}>
          <strong>会向上述部署绑定目标实际发送一次。</strong> 不能修改测试内容或收件目标；渠道版本变化使确认失效。超时不表示没有发送，未知时全局暂停，不重试。
        </div>
        <Input aria-label="确认测试渠道 ID" autoComplete="off" value={typed} onChange={e => { setTyped(e.target.value); setAck(false) }} placeholder="输入完整渠道 ID" />
        <Checkbox checked={ack} onChange={e => setAck(e.target.checked)}>我核对了目标说明与渠道版本，确认发送上述{isSMS(preview.record.provider) ? '签名、模板及固定参数对应的短信' : '固定正文'}一次；平台接受不代表送达。</Checkbox>
      </Flex>}
    </Modal>
  </Flex>
}
