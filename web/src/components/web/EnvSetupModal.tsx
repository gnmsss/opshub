import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { Button, Checkbox, Flex, Form, Input, InputNumber, Modal, Radio, Space, Spin, Typography } from 'antd'
import { detectionState } from '../../webDetection.mjs'
import { nativeSetupFormConfig, validNativePath } from '../../nativeSetupPaths.mjs'
import { createNativeSetupRun, setupDiagnosticText } from '../../nativeSetup.mjs'
import { nativeSetupApi, type NativeSetupStatus, type NativeSetupPrepared } from '../../nativeSetupReservation.mjs'

import { webApi, webStreams, type WebDetection, type WebEnv } from '../../api'
import FieldHint from '../common/FieldHint'
import IncidentBanner from '../common/IncidentBanner'
import StatusPill from '../common/StatusPill'
import type { StreamJob } from '../StreamOutput'

const statusLabels = { reserved: '已预留，后续结果未确认', dispatching: '派发已登记，结果未确认', not_started: '确认未开始', completed: '本次配置完成', needs_review: '需要人工核查', unknown: '结果未知' }
const reasonLabels = { ready: '可申请准备', active: '进行中或已中断，结果未确认', needs_review: '需要人工核查', unknown: '结果未知', audit_unconfirmed: '审计结果未确认', unsupported: '当前目标不支持' }

interface Props {
  scopeServerId?: string
  server: { id: string; name: string } | null
  onClose: () => void
  onStart: (job: StreamJob) => void
}

/** Choose and set up how a server hosts websites. */
export default function EnvSetupModal({ server, scopeServerId = 'all', onClose, onStart }: Props) {
  return server && (scopeServerId === 'all' || scopeServerId === server.id) ? <EnvironmentForm key={server.id} server={server} onClose={onClose} onStart={onStart} /> : null
}

function EnvironmentForm({ server, onClose, onStart }: Props & { server: NonNullable<Props['server']> }) {
  const [form] = Form.useForm()
  const [detect, setDetect] = useState<WebDetection | null>(null)
  const [env, setEnv] = useState<WebEnv | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [control, setControl] = useState('not_ready')
  const [refresh, setRefresh] = useState(0)
  const dispatched = useRef(false)
  const reqSeqRef = useRef(0)
  const [submitting, setSubmitting] = useState(false)
  const alive = useRef(true)
  const mode = Form.useWatch('mode', form)
  const [nativeStatus, setNativeStatus] = useState<NativeSetupStatus | null>(null)
  const [statusRefresh, setStatusRefresh] = useState(0)
  const statusGeneration = useRef(0)
  const statusController = useRef<AbortController | null>(null)
  const [statusLoading, setStatusLoading] = useState(false)
  const [statusError, setStatusError] = useState('')
  const [prepared, setPrepared] = useState<NativeSetupPrepared | null>(null)
  const [confirmed, setConfirmed] = useState(false)
  const [prepareError, setPrepareError] = useState('')
  const [now, setNow] = useState(Date.now())
  const prepareController = useRef<AbortController | null>(null)
  // Revoke deferred validation in the commit that removes the old host form.
  useLayoutEffect(() => () => {
    alive.current = false
    ++reqSeqRef.current
    ++statusGeneration.current
    prepareController.current?.abort()
    statusController.current?.abort()
  }, [])
  const clearPreparation = () => {
    ++reqSeqRef.current
    prepareController.current?.abort()
    prepareController.current = null
    setPrepared(null)
    setConfirmed(false)
  }
  const invalidateStatus = () => {
    ++statusGeneration.current
    statusController.current?.abort()
    statusController.current = null
    setNativeStatus(null)
    setStatusError('')
    setStatusLoading(true)
  }
  const close = () => { clearPreparation(); invalidateStatus(); onClose() }
  const readRecord = () => {
    if (dispatched.current || submitting || statusLoading) return
    clearPreparation()
    setPrepareError('')
    invalidateStatus()
    setStatusRefresh((n) => n + 1)
  }

  useEffect(() => {
    const controller = new AbortController()
    let current = true
    const epoch = ++statusGeneration.current
    statusController.current = controller
    const isCurrent = () => current && epoch === statusGeneration.current && !controller.signal.aborted
    setNativeStatus(null)
    setStatusError('')
    setStatusLoading(true)
    nativeSetupApi.status(server.id, controller.signal)
      .then((value) => { if (isCurrent()) setNativeStatus(value) })
      .catch(() => { if (isCurrent()) { setNativeStatus(null); setStatusError('本机配置尝试记录未读取，禁止准备或执行；可点击读取记录重读。') } })
      .finally(() => { if (isCurrent()) setStatusLoading(false) })
    return () => { current = false; controller.abort(); if (statusController.current === controller) statusController.current = null; prepareController.current?.abort() }
  }, [server.id, refresh, statusRefresh])

  useEffect(() => {
    if (!prepared) return
    setNow(Date.now())
    const timer = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(timer)
  }, [prepared])

  useEffect(() => {
    ++reqSeqRef.current
    const controller = new AbortController()
    let current = true
    alive.current = true
    setLoading(true)
    setError('')
    setControl('not_ready')
    setDetect(null)
    setEnv(null)
    webApi
      .env(server.id, controller.signal)
      .then((r) => {
        if (!current) return
        setControl(r.control_status ?? 'not_ready')
        setDetect(r.detect ?? null)
        setEnv(r.env)
        form.setFieldsValue({
          mode: r.env?.mode ?? (detectionState(r.detect).nativeReady && !detectionState(r.detect).dockerReady ? 'native' : 'docker'),
          base_dir: r.env?.base_dir ?? '/opt/opshub',
          http_port: r.env?.http_port ?? 80,
          https_port: r.env?.https_port ?? 443,
          nginx_bin: r.env?.nginx_bin || r.detect?.native_nginx_bin || '',
          nginx_conf_dir: r.env?.nginx_conf_dir || r.detect?.native_conf_dir || '/etc/nginx/conf.d',
        })
      })
      .catch(() => { if (current) setError('环境读取未完成或失败，当前状态待检测，不能判断是否安装。可重新检测。') })
      .finally(() => { if (current) setLoading(false) })
    return () => { ++reqSeqRef.current; current = false; alive.current = false; controller.abort() }
  }, [server.id, form, refresh])

  const state = detectionState(detect)
  const allowed = control === 'ready' && !loading && !error && (mode === 'native' || mode === 'docker' && state.dockerReady)

  const nativeAllowed = allowed && !statusLoading && !statusError && nativeStatus?.can_prepare === true
  const expired = prepared !== null && prepared.expires_at * 1000 <= now
  const prepare = async () => {
    if (!nativeAllowed || dispatched.current || submitting) return
    const expectedGeneration = reqSeqRef.current
    dispatched.current = true
    setSubmitting(true)
    setPrepareError('')
    let sent = false
    const controller = new AbortController()
    prepareController.current = controller
    try {
      const values = await form.validateFields()
      if (!alive.current || reqSeqRef.current !== expectedGeneration) return
      const config = nativeSetupFormConfig(values, form.getFieldValue('base_dir'))
      sent = true
      const value = await nativeSetupApi.prepare(server.id, config, controller.signal)
      if (!alive.current || reqSeqRef.current !== expectedGeneration || controller.signal.aborted) return
      setPrepared(value)
      setConfirmed(false)
      setNow(Date.now())
    } catch {
      if (!alive.current || reqSeqRef.current !== expectedGeneration) return
      setPrepared(null)
      setConfirmed(false)
      if (sent) {
        setNativeStatus(null)
        setPrepareError('准备登记结果未确认；本步骤不会调用 Agent。不要重复准备，请先显式重新检测尝试状态，再决定是否重新准备。')
      }
    } finally {
      if (prepareController.current === controller) prepareController.current = null
      if (alive.current && reqSeqRef.current === expectedGeneration) {
        dispatched.current = false
        setSubmitting(false)
      }
    }
  }

  const submit = async () => {
    if (!allowed || dispatched.current || submitting) return
    if (mode === 'native') {
      if (!prepared) { await prepare(); return }
      if (!confirmed || expired || prepared.expires_at * 1000 <= Date.now()) return
      dispatched.current = true
      setSubmitting(true)
      const frozen = prepared
      const run = createNativeSetupRun(server.id, { ...frozen.config, attempt_id: frozen.attempt_id, token: frozen.token, confirmation: 'confirm-native-setup-v1' }, undefined, undefined, frozen)
      close()
      onStart({ title: `配置网站环境：${server.name}`, nativeSetup: true, servers: [server], run })
      return
    }
    const expectedGeneration = reqSeqRef.current
    dispatched.current = true
    setSubmitting(true)
    let v
    try { v = await form.validateFields() } catch { dispatched.current = false; if (alive.current) setSubmitting(false); return }
    if (!alive.current || reqSeqRef.current !== expectedGeneration) return
    onClose()
    const dockerConfig = { mode: v.mode, base_dir: v.base_dir, http_port: v.http_port, https_port: v.https_port }
    onStart({ title: `配置网站环境：${server.name}`, servers: [server], run: (on) => webStreams.setupEnv(server.id, dockerConfig, on) })
  }

  const modalIssues: string[] = []
  if (error) modalIssues.push(error)
  if (statusError) modalIssues.push(statusError)
  if (mode === 'native' && prepareError) modalIssues.push(prepareError)
  if (mode === 'native' && prepared && expired) modalIssues.push('本次准备已过期，不能执行。请重新检测，再重新准备并确认。')

  return (
    <Modal open title={`网站环境：${server.name}`} onCancel={close} onOk={submit} okButtonProps={{ disabled: submitting || (mode === 'native' ? prepared ? !allowed || !confirmed || expired : !nativeAllowed : !allowed) }} okText={mode === 'native' ? prepared ? '确认执行本次配置' : '准备配置' : env ? '保存并重新应用' : '开始配置'} width={600} styles={{ body: { maxHeight: 'calc(100dvh - 220px)', overflowY: 'auto' } }} style={{ top: 24 }}>
      <Flex vertical gap={12}>
        {modalIssues.length > 0 && <IncidentBanner severity="warning" title={modalIssues.join('；')} dismissible={false} />}
        <Flex align="center" justify="space-between" wrap="wrap" gap={8}>
          {!loading && control !== 'ready' ? (
            <StatusPill
              tone="warn"
              label={control === 'ssh_pending' ? 'SSH 未接通检测 · 待检测' : 'Agent 控制通道未就绪 · 待检测'}
              tooltip={control === 'ssh_pending' ? 'SSH 连接仅已保存配置，尚未接通网站环境检测。当前待检测，不代表未安装。' : 'Agent 控制通道尚未就绪，当前待检测，不代表未安装。'}
            />
          ) : (
            <StatusPill tone={loading ? 'brand' : 'ok'} label={loading ? '检测环境中…' : '控制通道已就绪'} />
          )}
          <Button size="small" disabled={loading || submitting} onClick={() => { if (dispatched.current) return; clearPreparation(); invalidateStatus(); setPrepareError(''); setRefresh((n) => n + 1) }}>重新检测</Button>
        </Flex>
        <section aria-label="本机配置持久记录" style={{ overflowWrap: 'anywhere', padding: '10px 12px', borderRadius: 8, background: 'var(--oh-bg-subtle)', border: '1px solid var(--oh-border)' }}>
          <Flex justify="space-between" align="center" gap={8} style={{ marginBottom: 6 }}>
            <Typography.Text strong style={{ fontSize: 13 }}>本机配置持久记录</Typography.Text>
            <Button size="small" disabled={submitting || statusLoading} onClick={readRecord}>读取记录</Button>
          </Flex>
          <FieldHint>仅从主控读取已保存记录，不调用 Agent、不重新检测、不执行配置，也不会解除未知状态。</FieldHint>
          {statusLoading && <Typography.Text style={{ display: 'block', marginTop: 6, fontSize: 12 }}>正在独立读取本机配置尝试状态…</Typography.Text>}
          {nativeStatus && (
            <Flex vertical gap={6} style={{ marginTop: 8, fontSize: 12 }}>
              <div>记录状态：{reasonLabels[nativeStatus.reason]}；{nativeStatus.can_prepare ? '允许申请准备，不保证准备成功' : '当前不可准备'}。</div>
              {nativeStatus.latest ? <>
                <div style={{ color: 'var(--oh-text-secondary)' }}>
                  最近尝试：{nativeStatus.latest.id} · 状态：{statusLabels[nativeStatus.latest.status]}<br />
                  登记：{new Date(nativeStatus.latest.created_at * 1000).toLocaleString()} · 派发：{nativeStatus.latest.started_at ? new Date(nativeStatus.latest.started_at * 1000).toLocaleString() : '无记录'} · 结果：{nativeStatus.latest.finished_at ? new Date(nativeStatus.latest.finished_at * 1000).toLocaleString() : '无记录'}
                </div>
                {nativeStatus.latest.status === 'completed' ? (
                  <StatusPill tone="ok" label="历史成功回执" tooltip="这是历史成功回执，不证明当前配置、服务健康或仍在运行。" />
                ) : (nativeStatus.latest.status === 'needs_review' || nativeStatus.latest.status === 'not_started') && nativeStatus.latest.diagnostic ? (
                  <StatusPill tone="warn" label={setupDiagnosticText(nativeStatus.latest.diagnostic)} />
                ) : (
                  <StatusPill tone="warn" label="无阶段诊断 · 请人工核查" tooltip="没有可用于此状态的阶段诊断。不能据此判断当前执行是否存活、是否已有副作用或后续步骤是否完成。" />
                )}
              </> : <FieldHint>当前未返回配置尝试记录；不代表远端没有配置或没有发生过变更。</FieldHint>}
            </Flex>
          )}
        </section>
        {mode === 'native' && (
          <FieldHint>准备仅登记数据库与审计，不调用 Agent；每次均需独立确认，到期仅使本次确认失效。</FieldHint>
        )}
        {loading ? (
          <Spin />
        ) : (
          <Form form={form} layout="vertical" disabled={submitting} onValuesChange={() => { clearPreparation(); setPrepareError('') }}>
            <Form.Item name="mode" label="Nginx 运行方式">
              <Radio.Group>
                <Space orientation="vertical">
                  <Radio value="docker" disabled={control !== 'ready' || !state.dockerReady}>
                    <b>OpsHub 管理的 Nginx 容器</b>（推荐）
                    <Typography.Paragraph type="secondary" style={{ margin: 0 }}>
                      自动部署 nginx 容器（主机网络），配置隔离、升级方便，可反向代理本机任意端口。
                      {state.dockerText}
                    </Typography.Paragraph>
                  </Radio>
                  <Radio value="native" disabled={control !== 'ready'}>
                    <b>使用本机已安装的 Nginx</b>
                    {detect?.native_version && ` ${detect.native_version}`}
                    <Typography.Paragraph type="secondary" style={{ margin: 0 }}>
                      {state.nativeText} {state.configText}
                    </Typography.Paragraph>
                  </Radio>
                </Space>
              </Radio.Group>
            </Form.Item>
            {Boolean(detect?.external_web_containers?.length) && (
              <div style={{ padding: '8px 12px', marginBottom: 12, borderRadius: 8, background: 'var(--oh-warn-soft)', color: 'var(--oh-text-secondary)', border: '1px solid var(--oh-border)' }}>
                已发现第三方 Web 容器，请核对监听端口，避免直接部署默认 80 / 443 容器造成冲突。
                {detect?.external_web_containers?.slice(0, 20).map((c) => (
                  <div key={c.name} style={{ overflowWrap: 'anywhere', fontSize: 12 }}>
                    {c.name} · {c.image} · {c.network_mode === 'host'
                      ? 'host 网络模式，可能占用 80/443，请核对实际监听'
                      : c.ports?.map((p) => `${p.ip || '*'}:${p.public_port || '未映射'} → ${p.private_port}/${p.type}`).join('，') || '未返回端口映射'}
                  </div>
                ))}
              </div>
            )}
            {mode === 'native' && (<>
              <Form.Item
                name="nginx_bin"
                label="Nginx 可执行文件路径"
                extra="已确认自动探测时可留空沿用 Agent PATH 中的 nginx；也可指定 OpenResty、宝塔或源码安装的绝对路径"
                rules={[
                  { required: !state.nativeReady, message: '请指定实际 Nginx 二进制绝对路径' },
                  { validator: (_, v) => !v || validNativePath(v) ? Promise.resolve() : Promise.reject(new Error('需要无空白、无 .. 的规范绝对路径')) },
                ]}
              >
                <Input placeholder="/usr/sbin/nginx" />
              </Form.Item>
              <Form.Item
                name="nginx_conf_dir"
                label="站点配置目录"
                extra="该目录必须已被所选 Nginx 主配置的 include 引用；执行前由后端重新核查"
                rules={[
                  { required: true },
                  { validator: (_, v) => validNativePath(v) ? Promise.resolve() : Promise.reject(new Error('需要无空白、无 .. 的规范绝对路径')) },
                ]}
              >
                <Input placeholder="/etc/nginx/conf.d" />
              </Form.Item>
              {detect?.native_nginx_conf && <FieldHint>探测主配置：{detect.native_nginx_conf}</FieldHint>}
              <FieldHint>目前使用该二进制编译时的默认主配置；暂不支持以 -c 指定其他主配置的实例。</FieldHint>
            </>)}
            {mode === 'docker' && (
              <Form.Item
                name="base_dir"
                label="数据目录"
                extra="Nginx 配置、证书、网站文件和日志都存放在这里"
                rules={[{ required: true }, { pattern: /^\/[A-Za-z0-9._/@+-]*$/, message: '必须是绝对路径' }]}
              >
                <Input />
              </Form.Item>
            )}
            <Space size="large">
              <Form.Item name="http_port" label="HTTP 端口" rules={[{ required: true }]}>
                <InputNumber min={1} max={65535} />
              </Form.Item>
              <Form.Item name="https_port" label="HTTPS 端口" rules={[{ required: true }]}>
                <InputNumber min={1} max={65535} />
              </Form.Item>
            </Space>
            <FieldHint>一般保持 80 / 443（申请 Let's Encrypt 证书需公网可访问 80 端口）；前置代理时可改用其他端口。</FieldHint>
            {mode === 'native' && (
              <div style={{ marginTop: 8, padding: '8px 12px', borderRadius: 8, background: 'var(--oh-warn-soft)', border: '1px solid var(--oh-warn)', fontSize: 12 }}>
                本机模式可能覆盖公共配置文件，失败或中断不保证原子回滚，请先确认可接受并准备人工核查。
              </div>
            )}
          </Form>
        )}
        {mode === 'native' && prepared && (
          <div style={{ overflowWrap: 'anywhere', padding: '10px 12px', borderRadius: 8, background: 'var(--oh-bg-subtle)', border: '1px solid var(--oh-border)' }}>
            <Typography.Text strong style={{ display: 'block', marginBottom: 6 }}>冻结的本次配置</Typography.Text>
            <Typography.Paragraph style={{ marginBottom: 8, fontSize: 12 }}>目标：{server.name}（{server.id}）<br />尝试 ID：{prepared.attempt_id}<br />配置摘要：{prepared.config_sha256}<br />Nginx 命令：{prepared.config.nginx_bin || 'nginx（Agent PATH）'}<br />本机配置目录：{prepared.config.nginx_conf_dir || '/etc/nginx/conf.d'}<br />HTTP / HTTPS：{prepared.config.http_port} / {prepared.config.https_port}<br />上次尝试：{prepared.previous_id || '无'}；状态：{prepared.previous_status ? statusLabels[prepared.previous_status] : '无'}<br />有效期至：{new Date(prepared.expires_at * 1000).toLocaleString()}</Typography.Paragraph>
            <Checkbox checked={confirmed} disabled={expired || submitting} onChange={(e) => setConfirmed(e.target.checked)}>我确认对上述精确目标执行本次配置，可能覆盖公共配置、重应用网站并 reload；失败或中断可能已有副作用，不保证回滚。</Checkbox>
          </div>
        )}
      </Flex>
    </Modal>
  )
}
