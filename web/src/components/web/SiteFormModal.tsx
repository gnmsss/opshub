import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { App, Button, Collapse, Flex, Form, Input, InputNumber, Modal, Radio, Select, Switch, Typography } from 'antd'

import { webApi, type ServerWebEnv, type Site, type SiteInput, type SiteType } from '../../api'
import { extractNginxValidationDetails } from '../../services/wave1Api'
import { wave2Api, type AppInstance, type RewritePreset } from '../../services/wave2Api'
import { buildSiteEditPayload, createSiteEditGuard, matchesSiteEditBaseline, redactedSiteEditChanges, sameSiteEditPayload } from '../../siteEditPreview.mjs'
import CodeMirrorField from '../common/CodeMirrorField'
import IncidentBanner from '../common/IncidentBanner'
import StatusPill from '../common/StatusPill'

interface Props {
  open: boolean
  site: Site | null // null = create
  currentSite: Site | null // current successful list view; null also covers read uncertainty
  scopeServerId?: string
  envs: ServerWebEnv[]
  onClose: (saved: boolean) => void
}

const DEFAULTS = { preserve_host: true, max_body_mb: 50, gzip: true, force_https: false, hsts: false, redirect_code: 301 }

export default function SiteFormModal({ open, site, currentSite, envs, scopeServerId = 'all', onClose }: Props) {
  const { message } = App.useApp()
  const [form] = Form.useForm()
  const [action, setAction] = useState<'preview' | 'save' | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [nginxDiag, setNginxDiag] = useState<{ line?: number; output?: string; diskRestored?: boolean } | null>(null)
  const [stale, setStale] = useState(false)
  const [preview, setPreview] = useState<readonly string[] | null>(null)
  const previewPayload = useRef<SiteInput | null>(null)
  const [guard] = useState(createSiteEditGuard)
  const [rewritePresets, setRewritePresets] = useState<RewritePreset[]>([])
  const [appInstances, setAppInstances] = useState<AppInstance[]>([])
  const clearPreview = () => { previewPayload.current = null; setPreview(null) }
  const staleNow = open && !!site && !matchesSiteEditBaseline(site, currentSite)
  const blocked = stale || staleNow
  const showingPreview = open && !!site && !blocked && preview !== null
  const type: SiteType = Form.useWatch('type', form)
  const serverId: string | undefined = Form.useWatch('server_id', form)
  const rateLimitEnabled = Form.useWatch(['config', 'rate_limit', 'enabled'], form)
  const hotlinkEnabled = Form.useWatch(['config', 'hotlink_protection', 'enabled'], form)
  const selectedPresetId = Form.useWatch(['config', 'rewrite_preset'], form)

  const ready = envs.filter((e) => e.env && e.online && (scopeServerId === 'all' || e.server_id === scopeServerId))

  useLayoutEffect(() => {
    guard.reset(open, site)
    clearPreview()
    setStale(false)
    setAction(null)
    setError(null)
    setNginxDiag(null)
    if (!open) return
    form.resetFields()
    if (site) {
      form.setFieldsValue({
        server_id: site.server_id,
        domains: site.domains,
        type: site.type,
        config: {
          ...DEFAULTS,
          ...site.config,
          app_instance_id: site.app_instance_id || site.config.app_instance_id || undefined,
          rewrite_preset: site.rewrite_preset || site.config.rewrite_preset || '',
          default_docs: site.default_docs ?? site.config.default_docs ?? [],
          rate_limit: site.rate_limit ?? site.config.rate_limit ?? { enabled: false, requests_per_second: 20, burst: 40, nodelay: true },
          hotlink_protection: site.hotlink_protection ?? site.config.hotlink_protection ?? { enabled: false, extensions: ['png', 'jpg', 'jpeg', 'gif', 'webp'], allowed_referers: [], allow_empty_referer: true },
        },
      })
    } else {
      form.setFieldsValue({
        server_id: ready.length === 1 ? ready[0].server_id : undefined,
        domains: [],
        type: 'static',
        config: {
          ...DEFAULTS,
          rewrite_preset: '',
          default_docs: [],
          rate_limit: { enabled: false, requests_per_second: 20, burst: 40, nodelay: true },
          hotlink_protection: { enabled: false, extensions: ['png', 'jpg', 'jpeg', 'gif', 'webp'], allowed_referers: [], allow_empty_referer: true },
        },
      })
    }
    return () => guard.reset(false, null)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, site, form, guard])

  useLayoutEffect(() => {
    if (guard.checkBaseline(currentSite)) { setStale(true); clearPreview(); setAction(null); setError(null) }
  }, [open, site, currentSite, guard])

  useEffect(() => {
    if (!open) return
    const ctrl = new AbortController()
    void wave2Api.rewritePresets(ctrl.signal).then((list) => {
      if (ctrl.signal.aborted) return
      setRewritePresets(Array.isArray(list) ? list : [])
    }).catch(() => {})
    return () => ctrl.abort()
  }, [open])

  useEffect(() => {
    const sid = site?.server_id || serverId
    if (!open || !sid) {
      setAppInstances([])
      return
    }
    const ctrl = new AbortController()
    void wave2Api.listAppInstances({ server_id: sid }, ctrl.signal).then((list) => {
      if (ctrl.signal.aborted) return
      setAppInstances(Array.isArray(list) ? list : [])
    }).catch(() => {})
    return () => ctrl.abort()
  }, [open, site?.server_id, serverId])

  const env = envs.find((e) => e.server_id === serverId)?.env
  const defaultRoot = env ? `${env.mode === 'native' ? '/var/www' : `${env.base_dir}/www`}/<主域名>` : ''
  const selectedPreset = rewritePresets.find((p) => p.id === selectedPresetId)

  const checkDraft = async (mode: 'preview' | 'save') => {
    if (!open || blocked || (mode === 'preview' && !site)) return
    const attempt = guard.begin()
    if (!attempt) return
    setAction(mode)
    setError(null)
    setNginxDiag(null)
    try {
      let v: SiteInput
      try { v = (await form.validateFields()) as SiteInput } catch {
        if (mode === 'save' && guard.current(attempt) && previewPayload.current) clearPreview()
        return // native form validation, no request
      }
      if (!guard.current(attempt)) return
      if (scopeServerId !== 'all' && (site?.server_id || v.server_id) !== scopeServerId) return
      if (site) {
        const payload = buildSiteEditPayload(site, v)
        if (mode === 'preview') {
          const changes = redactedSiteEditChanges(site, payload)
          previewPayload.current = payload
          setPreview(changes)
          return
        }
        if (previewPayload.current && !sameSiteEditPayload(previewPayload.current, payload)) {
          clearPreview()
          setError('草稿已变化，请重新查看变更概览后再决定是否保存。')
          return
        }
        await webApi.updateSite(site.id, payload)
      } else {
        await webApi.createSite(v)
      }
      if (!guard.current(attempt)) return
      message.success(site ? '服务器已返回保存确认' : '网站已创建')
      onClose(true)
    } catch (e) {
      if (guard.current(attempt)) {
        if (mode === 'preview') {
          setError('本地变更概览无法生成，未发送请求。')
        } else {
          const diag = extractNginxValidationDetails(e)
          if (diag.output || diag.line || diag.diskRestored !== undefined) {
            setNginxDiag({ line: diag.line, output: diag.output, diskRestored: diag.diskRestored })
            setError(diag.message || (site ? 'Nginx 校验未通过，未确认保存结果。' : (e as Error).message))
          } else {
            setError(site ? '未确认保存结果。该请求可能已提交，请返回列表核对站点后再操作。' : (e as Error).message)
          }
        }
      }
    } finally {
      if (guard.finish(attempt)) setAction(null)
    }
  }
  const cancel = () => {
    if (action === 'save') return
    guard.reset(false, null)
    clearPreview()
    onClose(false)
  }

  const filteredInstances = type === 'php'
    ? appInstances.filter((a) => a.language === 'php')
    : appInstances

  return (
    <Modal
      open={open}
      title={site ? '编辑网站' : '添加网站'}
      onCancel={cancel}
      footer={site ? <Flex justify="end" gap={8} wrap>
        <Button disabled={action === 'save'} onClick={cancel}>取消</Button>
        {showingPreview
          ? <Button disabled={!!action} onClick={() => { clearPreview(); setError(null) }}>返回编辑</Button>
          : <Button disabled={blocked || action === 'save'} loading={action === 'preview'} onClick={() => void checkDraft('preview')}>查看变更概览</Button>}
        <Button type="primary" loading={action === 'save'} disabled={blocked || action === 'preview'} onClick={() => void checkDraft('save')}>保存</Button>
      </Flex> : undefined}
      onOk={() => void checkDraft('save')}
      okText="创建"
      confirmLoading={action === 'save'}
      width={680}
      destroyOnHidden
    >
      {error && (
        <div style={{ marginBottom: 14 }}>
          <IncidentBanner
            severity="error"
            dismissible={false}
            title={<span style={{ whiteSpace: 'pre-wrap' }}>{error}</span>}
          />
          {nginxDiag && (
            <Flex vertical gap={8} style={{ marginTop: 8 }}>
              <Flex gap={8} wrap="wrap">
                {nginxDiag.line && <StatusPill tone="err" label={`nginx -t 定位行号：第 ${nginxDiag.line} 行`} mono />}
                {nginxDiag.diskRestored && <StatusPill tone="ok" label="磁盘原配置已自动回滚" />}
              </Flex>
              {nginxDiag.output && (
                <pre
                  className="oh-code-surface"
                  style={{
                    maxHeight: 180,
                    overflow: 'auto',
                    padding: 10,
                    margin: 0,
                    border: '1px solid var(--oh-code-border)',
                    borderRadius: 6,
                  }}
                >
                  {nginxDiag.output}
                </pre>
              )}
            </Flex>
          )}
        </div>
      )}
      {site && blocked && (
        <div style={{ marginBottom: 14 }}>
          <IncidentBanner
            severity="warning"
            dismissible={false}
            title="无法确认原站点仍与最新列表一致：请关闭后从成功读取的列表重新打开站点，不能用本地概览防止并发更新。"
          />
        </div>
      )}
      {site && !blocked && (
        <div style={{ marginBottom: 12 }}>
          <StatusPill
            tone="brand"
            label="保存会提交至服务器，可能改变当前站点"
            tooltip="概览只比较本地保存输入，不发请求，不校验或应用 Nginx 配置，也不保证提交时网站还未被其他操作修改。"
          />
        </div>
      )}
      {showingPreview && <section aria-label="本地脱敏变更概览">
        <Typography.Title level={5}>本地脱敏变更概览</Typography.Title>
        {preview.length ? <ul>{preview.map(label => <li key={label}>{label}：已改（值隐藏）</li>)}</ul> : <p>没有可比较的输入变更。</p>}
        <Typography.Text type="secondary">仅显示变更字段，不显示配置原值或新值。</Typography.Text>
      </section>}
      <div hidden={showingPreview || blocked} aria-hidden={showingPreview || blocked || undefined}>
      <Form form={form} layout="vertical" preserve={false} disabled={action === 'save'} onValuesChange={() => { guard.changed(); clearPreview() }}>
        {!site && (
          <Form.Item name="server_id" label="服务器" rules={[{ required: true, message: '请选择服务器' }]}>
            <Select
              placeholder="选择服务器"
              options={ready.map((e) => ({ value: e.server_id, label: e.server_name }))}
              notFoundContent="没有已配置网站环境的在线服务器"
            />
          </Form.Item>
        )}
        <Form.Item
          name="domains"
          label="域名"
          extra="输入后回车，可添加多个（支持 *.example.com 通配符域名）。第一个为主域名。"
          rules={[{ required: true, message: '至少填写一个域名' }]}
        >
          <Select mode="tags" tokenSeparators={[',', ' ', '\n']} open={false} placeholder="example.com" />
        </Form.Item>
        <Form.Item name="type" label="类型">
          <Radio.Group
            optionType="button"
            options={[
              { value: 'static', label: '静态网站' },
              { value: 'proxy', label: '反向代理' },
              { value: 'php', label: 'PHP 站点' },
              { value: 'app', label: '托管应用' },
              { value: 'redirect', label: '跳转' },
            ]}
          />
        </Form.Item>

        {type === 'static' && (
          <>
            <Form.Item name={['config', 'root']} label="网站目录" extra={`留空则使用 ${defaultRoot}，不存在时会自动创建`}>
              <Input placeholder={defaultRoot} />
            </Form.Item>
            <Form.Item name={['config', 'spa']} label="单页应用（SPA）" valuePropName="checked" extra="找不到的路径都返回 index.html（Vue / React 前端路由需要开启）">
              <Switch />
            </Form.Item>
          </>
        )}
        {type === 'proxy' && (
          <>
            <Form.Item
              name={['config', 'upstream']}
              label="代理目标"
              extra="例如本机端口 http://127.0.0.1:3000，或内网地址 http://10.0.0.5:8080。已支持 WebSocket。"
              rules={[{ required: true, message: '请填写代理目标' }, { pattern: /^https?:\/\/\S+$/, message: '以 http:// 或 https:// 开头' }]}
            >
              <Input placeholder="http://127.0.0.1:3000" />
            </Form.Item>
            <Form.Item name={['config', 'preserve_host']} label="传递原始 Host 头" valuePropName="checked">
              <Switch />
            </Form.Item>
          </>
        )}
        {(type === 'php' || type === 'app') && (
          <>
            <Form.Item
              name={['config', 'app_instance_id']}
              label={type === 'php' ? '绑定 PHP 运行实例（自动关联 FPM Upstream）' : '绑定托管应用实例（自动关联 Upstream）'}
              rules={[{ required: true, message: '请选择该服务器上的运行实例' }]}
            >
              <Select
                allowClear
                placeholder="从「多语言运行环境」选择已创建实例"
                notFoundContent="该主机暂无可用托管应用实例，请先在「运行环境」创建"
                options={filteredInstances.map((a) => ({
                  value: a.id,
                  label: `${a.name} (${a.language} ${a.runtime_version} · :${a.port})`,
                }))}
              />
            </Form.Item>
            {type === 'php' && (
              <Form.Item name={['config', 'root']} label="PHP 网站根目录" extra="留空则默认使用运行实例的根目录">
                <Input className="oh-mono" placeholder={defaultRoot} />
              </Form.Item>
            )}
          </>
        )}
        {type === 'redirect' && (
          <>
            <Form.Item
              name={['config', 'redirect_url']}
              label="跳转到"
              rules={[{ required: true, message: '请填写跳转地址' }, { pattern: /^https?:\/\/\S+$/, message: '以 http:// 或 https:// 开头' }]}
            >
              <Input placeholder="https://www.example.com" />
            </Form.Item>
            <Form.Item name={['config', 'redirect_code']} label="跳转方式">
              <Radio.Group
                options={[
                  { value: 301, label: '301 永久' },
                  { value: 302, label: '302 临时' },
                ]}
              />
            </Form.Item>
            <Form.Item name={['config', 'keep_path']} label="保留路径和参数" valuePropName="checked">
              <Switch />
            </Form.Item>
          </>
        )}

        <Collapse
          size="small"
          items={[
            {
              key: 'adv',
              label: '高级设置（伪静态 / 默认文档 / 限流 / 防盗链 / 自定义 Nginx）',
              forceRender: true,
              children: (
                <>
                  <Flex gap={12} wrap="wrap">
                    <Form.Item name={['config', 'max_body_mb']} label="上传大小限制（MB）" style={{ width: 170 }}>
                      <InputNumber min={1} max={10240} style={{ width: '100%' }} />
                    </Form.Item>
                    <Form.Item name={['config', 'gzip']} label="Gzip 压缩" valuePropName="checked">
                      <Switch />
                    </Form.Item>
                  </Flex>

                  <Form.Item
                    name={['config', 'rewrite_preset']}
                    label="伪静态规则预设"
                    extra={selectedPreset?.description || '内置 WordPress / Laravel / ThinkPHP / Vue SPA / Typecho 等模板'}
                  >
                    <Select
                      allowClear
                      placeholder="不使用伪静态预设"
                      options={rewritePresets.map((p) => ({
                        value: p.id,
                        label: `${p.name} (${p.id})`,
                      }))}
                    />
                  </Form.Item>

                  <Form.Item
                    name={['config', 'default_docs']}
                    label="默认首页文档 (index)"
                    extra="输入后回车添加，如 index.html、index.php"
                  >
                    <Select mode="tags" tokenSeparators={[',', ' ']} open={false} placeholder="index.html, index.php" />
                  </Form.Item>

                  <Flex vertical gap={8} style={{ marginBottom: 12, padding: 10, border: '1px solid var(--oh-border)', borderRadius: 6 }}>
                    <Flex justify="space-between" align="center">
                      <Typography.Text strong style={{ fontSize: 12.5 }}>访问频率限流 (Rate Limit)</Typography.Text>
                      <Form.Item name={['config', 'rate_limit', 'enabled']} valuePropName="checked" style={{ marginBottom: 0 }}>
                        <Switch size="small" />
                      </Form.Item>
                    </Flex>
                    {rateLimitEnabled && (
                      <Flex gap={12} wrap="wrap">
                        <Form.Item name={['config', 'rate_limit', 'requests_per_second']} label="每秒请求数 (req/s)" style={{ width: 160, marginBottom: 0 }}>
                          <InputNumber min={1} max={10000} style={{ width: '100%' }} />
                        </Form.Item>
                        <Form.Item name={['config', 'rate_limit', 'burst']} label="突发队列 (burst)" style={{ width: 150, marginBottom: 0 }}>
                          <InputNumber min={0} max={50000} style={{ width: '100%' }} />
                        </Form.Item>
                        <Form.Item name={['config', 'rate_limit', 'nodelay']} label="nodelay" valuePropName="checked" style={{ marginBottom: 0 }}>
                          <Switch size="small" />
                        </Form.Item>
                      </Flex>
                    )}
                  </Flex>

                  <Flex vertical gap={8} style={{ marginBottom: 12, padding: 10, border: '1px solid var(--oh-border)', borderRadius: 6 }}>
                    <Flex justify="space-between" align="center">
                      <Typography.Text strong style={{ fontSize: 12.5 }}>防盗链保护 (Hotlink Protection)</Typography.Text>
                      <Form.Item name={['config', 'hotlink_protection', 'enabled']} valuePropName="checked" style={{ marginBottom: 0 }}>
                        <Switch size="small" />
                      </Form.Item>
                    </Flex>
                    {hotlinkEnabled && (
                      <>
                        <Form.Item name={['config', 'hotlink_protection', 'extensions']} label="受保护文件后缀" style={{ marginBottom: 8 }}>
                          <Select mode="tags" tokenSeparators={[',', ' ']} open={false} placeholder="png, jpg, gif, mp4" />
                        </Form.Item>
                        <Form.Item name={['config', 'hotlink_protection', 'allowed_referers']} label="允许的 Referer 域名" style={{ marginBottom: 8 }}>
                          <Select mode="tags" tokenSeparators={[',', ' ']} open={false} placeholder="example.com, *.example.com" />
                        </Form.Item>
                        <Form.Item name={['config', 'hotlink_protection', 'allow_empty_referer']} label="允许空 Referer（浏览器直接打开）" valuePropName="checked" style={{ marginBottom: 0 }}>
                          <Switch size="small" />
                        </Form.Item>
                      </>
                    )}
                  </Flex>

                  <Form.Item
                    name={['config', 'extra']}
                    label="自定义 Nginx 配置"
                    extra={
                      <Typography.Text type="secondary">
                        追加到 server 块中，例如 <code>location /api/ {'{ ... }'}</code>。{site ? '提交保存后才进入服务器现有的 Nginx 校验流程，概览不校验。' : '保存前会自动检查，有错误不会生效。'}
                      </Typography.Text>
                    }
                  >
                    <CodeMirrorField language="nginx" height={150} placeholder="# 可选自定义 Nginx 指令" />
                  </Form.Item>
                </>
              ),
            },
          ]}
        />
      </Form>
      </div>
    </Modal>
  )
}
