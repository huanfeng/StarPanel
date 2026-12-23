import { useEffect, useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { Button, Field, Input, Logo } from '@star/ui'
import { BRAND_GLYPH } from '../lib/brand'
import { api, login } from '../lib/api'

const USER_KEY = 'starpanel-username'

function savedUsername(): string {
  try {
    return localStorage.getItem(USER_KEY) ?? ''
  } catch {
    return '' // 隐私模式下可能不可用
  }
}

export default function Login() {
  const navigate = useNavigate()
  const initial = savedUsername()
  const [username, setUsername] = useState(initial)
  const [password, setPassword] = useState('')
  const [rememberUser, setRememberUser] = useState(Boolean(initial))
  const [stay, setStay] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [version, setVersion] = useState('')

  useEffect(() => {
    api<{ version?: string }>('/api/login').then(
      (r) => setVersion(r.version ?? ''),
      () => {}, // 版本号只是附带信息,取不到不影响登录
    )
  }, [])

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      await login(username.trim(), password, stay)
      try {
        if (rememberUser) localStorage.setItem(USER_KEY, username.trim())
        else localStorage.removeItem(USER_KEY)
      } catch {
        // 忽略存储失败
      }
      navigate('/', { replace: true })
    } catch (err) {
      setError((err as Error).message)
      setBusy(false)
    }
  }

  return (
    <div className="grid min-h-dvh place-items-center bg-bg p-4">
      {/* 标准的 username/password 字段与 autocomplete,浏览器的密码管理器可以记住账号密码 */}
      <form onSubmit={submit} method="post" className="w-full max-w-sm rounded-2xl border border-border bg-surface p-6 shadow-md">
        <Logo name="StarPanel" glyph={BRAND_GLYPH} className="mb-2" />
        <p className="mb-6 text-sm text-muted">使用管理员账号管理家庭网络。</p>
        <div className="grid gap-4">
          <Field label="账号">
            <Input
              name="username"
              autoComplete="username"
              autoCapitalize="none"
              spellCheck={false}
              maxLength={64}
              autoFocus={!initial}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
          </Field>
          <Field label="密码" error={error}>
            <Input
              name="password"
              type="password"
              autoComplete="current-password"
              maxLength={1024}
              autoFocus={Boolean(initial)}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </Field>
          <div className="flex flex-wrap gap-x-5 gap-y-2 text-sm">
            <label className="inline-flex items-center gap-2">
              <input type="checkbox" className="size-4 accent-[var(--accent)]" checked={rememberUser} onChange={(e) => setRememberUser(e.target.checked)} />
              记住账号
            </label>
            <label className="inline-flex items-center gap-2">
              <input type="checkbox" className="size-4 accent-[var(--accent)]" checked={stay} onChange={(e) => setStay(e.target.checked)} />
              保持登录 30 天
            </label>
          </div>
          <Button type="submit" variant="primary" size="lg" loading={busy} disabled={!username.trim() || !password}>
            登录
          </Button>
        </div>
        {version && <p className="mt-4 text-center text-xs text-muted">StarPanel v{version}</p>}
      </form>
    </div>
  )
}
