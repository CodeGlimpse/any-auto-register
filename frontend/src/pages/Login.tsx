import { useEffect, useRef, useState } from 'react'
import { App, Card, ConfigProvider, Form, Input, Button, Typography } from 'antd'
import type { InputRef } from 'antd'
import { LockOutlined, SafetyCertificateOutlined, UserOutlined } from '@ant-design/icons'
import { parseAdminLoginReceipt, parseAdminVerificationReceipt } from '@/lib/adminLoginReceipt'
import { readAdminBootstrapStatus } from '@/lib/adminBootstrapStatus'
import { setToken } from '@/lib/utils'
import { darkTheme } from '@/theme'

type Step = 'password' | '2fa'

function LoginContent() {
  const { message } = App.useApp()
  const [bootstrap, setBootstrap] = useState<'checking' | 'unavailable' | 'setup' | 'ready'>('checking')
  const [statusAttempt, setStatusAttempt] = useState(0)
  useEffect(() => {
    const controller = new AbortController()
    const timeout = window.setTimeout(() => {
      controller.abort()
      setBootstrap('unavailable')
    }, 6000)
    void fetch('/api/auth/status', { signal: controller.signal, cache: 'no-store' })
      .then(readAdminBootstrapStatus)
      .then(status => { if (!controller.signal.aborted) setBootstrap(status) })
      .catch(() => { if (!controller.signal.aborted) setBootstrap('unavailable') })
      .finally(() => window.clearTimeout(timeout))
    return () => {
      window.clearTimeout(timeout)
      controller.abort()
    }
  }, [statusAttempt])
  const [step, setStep] = useState<Step>('password')
  const previousStep = useRef(step)
  const activeInput = useRef<InputRef>(null)
  const [tempToken, setTempToken] = useState('')
  const [loading, setLoading] = useState(false)
  const totpRequest = useRef<AbortController | null>(null)

  useEffect(() => {
    if (previousStep.current === step) return
    previousStep.current = step
    activeInput.current?.focus()
  }, [step])

  useEffect(() => () => {
    const pending = totpRequest.current
    totpRequest.current = null
    pending?.abort()
  }, [])


  const handleLogin = async (values: { password: string }) => {
    if (bootstrap !== 'ready') return
    setLoading(true)
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: values.password }),
      })
      const data = await res.json().catch(() => null)
      if (!res.ok) {
        const detail = typeof data?.detail === 'string' ? data.detail : ''
        throw new Error(detail || '暂时无法登录，请稍后重试')
      }
      const receipt = parseAdminLoginReceipt(data)
      if (!receipt) throw new Error('登录响应不完整，请稍后重试')
      if (receipt.step === '2fa') {
        setTempToken(receipt.tempToken)
        setStep('2fa')
      } else {
        setToken(receipt.accessToken)
        window.location.href = '/'
      }
    } catch (error) {
      message.error(error instanceof Error ? error.message : '登录失败')
    } finally {
      setLoading(false)
    }
  }

  const returnToPassword = () => {
    const pending = totpRequest.current
    totpRequest.current = null
    pending?.abort()
    setLoading(false)
    setTempToken('')
    setStep('password')
  }

  const handleTotp = async (values: { code: string }) => {
    if (totpRequest.current) return
    const request = new AbortController()
    totpRequest.current = request
    setLoading(true)
    try {
      const res = await fetch('/api/auth/verify-totp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ temp_token: tempToken, code: values.code }),
        signal: request.signal,
      })
      const data = await res.json().catch(() => null)
      // An already processed response can arrive after cancellation. It
      // must not replace the newer challenge or install a browser session.
      if (totpRequest.current !== request) return
      if (!res.ok) {
        if (res.status === 401) {
          setTempToken('')
          setStep('password')
        }
        const detail = typeof data?.detail === 'string' ? data.detail : ''
        throw new Error(detail || (res.status === 401 ? '验证会话已失效，请重新输入密码' : '暂时无法验证，请稍后重试'))
      }
      const accessToken = parseAdminVerificationReceipt(data)
      if (!accessToken) {
        throw new Error('验证返回不完整，请稍后重试')
      }
      setToken(accessToken)
      window.location.href = '/'
    } catch (error) {
      if (totpRequest.current === request) {
        message.error(error instanceof Error ? error.message : '验证失败')
      }
    } finally {
      if (totpRequest.current === request) {
        totpRequest.current = null
        setLoading(false)
      }
    }
  }

  const cardStyle: React.CSSProperties = {
    width: 380,
    boxShadow: '0 8px 32px rgba(0,0,0,0.18)',
    borderRadius: 12,
  }

  const wrapStyle: React.CSSProperties = {
    minHeight: '100vh',
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    background: 'linear-gradient(135deg, #0f172a 0%, #1e293b 100%)',
  }

  if (step === '2fa') {
    return (
      <div style={wrapStyle}>
        <Card
          style={cardStyle}
          title={
            <div style={{ textAlign: 'center', padding: '8px 0' }}>
              <SafetyCertificateOutlined style={{ fontSize: 28, color: '#6366f1', marginBottom: 8, display: 'block' }} />
              <div style={{ fontSize: 18, fontWeight: 700 }}>双因素验证</div>
              <Typography.Text type="secondary" style={{ fontSize: 13, fontWeight: 400 }}>
                请输入验证器 App 中新的 6 位验证码；若刚使用过，请等待刷新。
              </Typography.Text>
            </div>
          }
        >
          <Form key="verification-entry" layout="vertical" onFinish={handleTotp} requiredMark={false}>
            <Form.Item
              name="code"
              label="验证码"
              rules={[
                { required: true, message: '请输入验证码' },
                { pattern: /^[0-9]{6}$/, message: '验证码为 6 位数字' },
              ]}
            >
              <Input
                ref={activeInput}
                prefix={<SafetyCertificateOutlined />}
                placeholder="000000"
                inputMode="numeric"
                autoComplete="one-time-code"
                size="large"
                maxLength={6}
                style={{ letterSpacing: 6, textAlign: 'center' }}
              />
            </Form.Item>
            <Form.Item style={{ marginBottom: 0, marginTop: 8 }}>
              <Button type="primary" htmlType="submit" block size="large" loading={loading}>
                验证并登录
              </Button>
            </Form.Item>
            <div style={{ textAlign: 'center', marginTop: 12 }}>
              <Button type="link" size="small" onClick={returnToPassword}>
                返回密码登录
              </Button>
            </div>
          </Form>
        </Card>
      </div>
    )
  }

  return (
    <div style={wrapStyle}>
      <Card
        style={cardStyle}
        title={
          <div style={{ textAlign: 'center', padding: '8px 0', background: 'transparent' }}>
            <UserOutlined style={{ fontSize: 28, color: '#6366f1', marginBottom: 8, display: 'block' }} />
            <div style={{ fontSize: 18, fontWeight: 700 }}>Account Manager</div>
            <Typography.Text type="secondary" style={{ fontSize: 13, fontWeight: 400 }}>
              {bootstrap === 'ready' ? '请输入密码登录' : '管理员登录'}
            </Typography.Text>
          </div>
        }
      >
        {bootstrap === 'checking' ? (
          <Typography.Paragraph role="status">正在检查管理员初始化状态…</Typography.Paragraph>
        ) : bootstrap === 'unavailable' ? (
          <>
            <Typography.Paragraph role="alert">暂时无法确认管理员初始化状态。</Typography.Paragraph>
            <Button onClick={() => {
              setBootstrap('checking')
              setStatusAttempt(attempt => attempt + 1)
            }}>重试状态检查</Button>
          </>
        ) : bootstrap === 'setup' ? (
          <Typography.Paragraph>
            请在服务主机的项目目录运行
            <Typography.Text code>python -m scripts.init_admin</Typography.Text>
            初始化管理员密码（Docker 请见 README），然后刷新本页。
          </Typography.Paragraph>
        ) : (
        <Form key="password-entry" layout="vertical" onFinish={handleLogin} requiredMark={false}>
          <Form.Item
            name="password"
            label="密码"
            rules={[{ required: true, message: '请输入密码' }]}
          >
            <Input.Password ref={activeInput} prefix={<LockOutlined />} placeholder="请输入访问密码" size="large" />
          </Form.Item>
          <Form.Item style={{ marginBottom: 0, marginTop: 8 }}>
            <Button type="primary" htmlType="submit" block size="large" loading={loading}>
              登录
            </Button>
          </Form.Item>
        </Form>
        )}
      </Card>
    </div>
  )
}

export default function Login() {
  return (
    <ConfigProvider theme={darkTheme}>
      <App>
        <LoginContent />
      </App>
    </ConfigProvider>
  )
}
