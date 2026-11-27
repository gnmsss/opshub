import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router'
import { Button, Dropdown, Flex, Form, Input, Typography } from 'antd'
import {
  LaptopOutlined,
  LockOutlined,
  MoonOutlined,
  SafetyOutlined,
  SunOutlined,
  UserOutlined,
} from '@ant-design/icons'

import { api } from '../api'
import IncidentBanner from '../components/common/IncidentBanner'
import OpsHubLogo from '../components/common/OpsHubLogo'
import StatusPill from '../components/common/StatusPill'
import {
  DEFAULT_PUBLIC_BOOTSTRAP,
  fetchPublicBootstrap,
  isMfaRequiredError,
  type PublicBootstrap,
} from '../services/capabilities'
import { useOpsHubTheme, type ThemePreference } from '../theme/ThemeProvider'
import { applyFaviconUrl, applyWhiteLabelCss } from '../utils/whitelabel'

export default function LoginPage() {
  const navigate = useNavigate()
  const { preference, resolved, setPreference, applyDefaultPreference } = useOpsHubTheme()
  const [bootstrap, setBootstrap] = useState<PublicBootstrap>(DEFAULT_PUBLIC_BOOTSTRAP)
  const [loading, setLoading] = useState(false)
  const [mfaStep, setMfaStep] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const controller = new AbortController()
    fetchPublicBootstrap(controller.signal)
      .then((info) => {
        if (info.setup_required) {
          navigate('/setup', { replace: true })
          return
        }
        setBootstrap(info)
        if (info.default_theme) {
          applyDefaultPreference(info.default_theme)
        }
        if (info.favicon_url) {
          applyFaviconUrl(info.favicon_url)
        }
        applyWhiteLabelCss(info.custom_css)
      })
      .catch(() => {})
    return () => {
      controller.abort()
    }
  }, [applyDefaultPreference, navigate])

  useEffect(() => {
    document.title = `登录 · ${bootstrap.brand_name || 'OpsHub'}`
  }, [bootstrap.brand_name])

  const onFinish = async (v: { username: string; password: string; totp_code?: string }) => {
    setLoading(true)
    setError(null)
    try {
      await api.login(v.username, v.password, v.totp_code?.trim())
      navigate('/', { replace: true })
    } catch (e) {
      if (isMfaRequiredError(e)) {
        setMfaStep(true)
        setError('请输入身份验证器中的 6 位 TOTP 验证码以完成登录')
      } else {
        setError((e as Error).message)
      }
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="oh-login-stage">
      <div className="oh-login-card">
        <Flex justify="space-between" align="center" style={{ marginBottom: 20 }}>
          <OpsHubLogo
            size={36}
            edition={bootstrap.edition}
            buildEdition={bootstrap.build_edition}
            brandName={bootstrap.brand_name}
            logoSvg={bootstrap.logo_svg}
            hideBadge={bootstrap.hide_badge}
            wordmarkColor="var(--oh-text-primary)"
            onDarkSurface={resolved === 'dark'}
          />
          <Dropdown
            menu={{
              selectedKeys: [preference],
              items: [
                { key: 'dark', icon: <MoonOutlined />, label: '深石板暗色' },
                { key: 'light', icon: <SunOutlined />, label: '冰川云浅色' },
                { key: 'system', icon: <LaptopOutlined />, label: '跟随系统' },
              ],
              onClick: ({ key }) => setPreference(key as ThemePreference),
            }}
            trigger={['click']}
          >
            <Button
              size="small"
              type="text"
              icon={resolved === 'dark' ? <MoonOutlined /> : <SunOutlined />}
              aria-label="切换主题"
            />
          </Dropdown>
        </Flex>

        <Typography.Paragraph style={{ marginTop: 0, marginBottom: 18, fontSize: 12.5, color: 'var(--oh-text-muted)' }}>
          {bootstrap.login_slogan || bootstrap.login_title || '一个控制台，管理你的所有 Linux 服务器'}
        </Typography.Paragraph>

        {error && (
          <div style={{ marginBottom: 14 }}>
            <IncidentBanner severity={mfaStep ? 'warning' : 'error'} title={error} dismissible={false} />
          </div>
        )}

        <Form layout="vertical" onFinish={onFinish} autoComplete="on">
          <Form.Item name="username" label="管理员账号" rules={[{ required: true, message: '请输入用户名' }]}>
            <Input prefix={<UserOutlined />} placeholder="请输入用户名" size="large" autoComplete="username" />
          </Form.Item>
          <Form.Item name="password" label="登录密码" rules={[{ required: true, message: '请输入密码' }]}>
            <Input.Password
              prefix={<LockOutlined />}
              placeholder="请输入密码"
              size="large"
              autoComplete="current-password"
            />
          </Form.Item>
          {mfaStep && (
            <Form.Item
              name="totp_code"
              label="双因素动态验证码 (TOTP 2FA)"
              rules={[{ required: true, message: '请输入 6 位动态验证码' }]}
            >
              <Input
                prefix={<SafetyOutlined />}
                placeholder="6 位数字验证码"
                size="large"
                maxLength={8}
                className="oh-mono"
                autoFocus
              />
            </Form.Item>
          )}
          <Flex justify="space-between" align="center" style={{ marginBottom: 16 }}>
            <Typography.Text style={{ fontSize: 11.5, color: 'var(--oh-text-muted)' }}>
              同源会话 · mTLS 控管底座
            </Typography.Text>
            <StatusPill
              tone={window.location.protocol === 'https:' ? 'ok' : 'neutral'}
              label={window.location.protocol === 'https:' ? 'HTTPS 安全传输' : '本地会话'}
            />
          </Flex>
          <Button type="primary" htmlType="submit" size="large" block loading={loading}>
            {mfaStep ? '验证并登录控制台' : '登录控制台'}
          </Button>
        </Form>

        <Flex
          justify="space-between"
          align="center"
          style={{
            marginTop: 18,
            paddingTop: 12,
            borderTop: '1px solid var(--oh-border)',
            fontSize: 11,
            color: 'var(--oh-text-muted)',
          }}
        >
          <span>{bootstrap.login_footer || `${bootstrap.brand_name} v2.0 · Nexus Core`}</span>
          <span>{bootstrap.edition === 'ee' ? '企业版 EE 控制台' : '社区版 CE 控制台'}</span>
        </Flex>
      </div>
    </div>
  )
}
