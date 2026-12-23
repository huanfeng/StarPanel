import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState, type FormEvent } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { toast } from 'sonner'
import { Button, Card, Field, Input, Switch, TopBar, useConfirm } from '@star/ui'
import { Tabs } from '../components/Tabs'
import { api } from '../lib/api'
import { AccessSettings } from './AccessSettings'
import { ProxySettings } from './ProxySettings'

interface Feature {
  name: string
  label: string
  enabled: boolean
  /** 正在运行的条目数(已启用的规则、任务、站点、证书) */
  active?: number
}

const FEATURE_HINTS: Record<string, string> = {
  rules: 'STUN 穿透与端口转发规则。',
  ddns: '把公网 IP 或穿透映射同步到域名解析。',
  proxy: '按域名把 HTTP/HTTPS 请求转发到内网服务。',
  acme: '自动签发和续期 HTTPS 证书,供反向代理等使用。',
  easytier: '把多个地点的设备连成一个虚拟网络。',
}
const FEATURE_PAGES: Record<string, string> = { rules: '/traversal', ddns: '/ddns', proxy: '/proxy', acme: '/certs', easytier: '/easytier' }
const FEATURE_UNITS: Record<string, string> = { rules: '条规则', ddns: '个任务', proxy: '个站点', acme: '张证书', easytier: '份配置' }
const FEATURE_EFFECTS: Record<string, string> = {
  rules: '所有穿透与转发会立即停止,依赖这些端口的服务将无法访问。',
  ddns: '域名解析不再随 IP 变化更新。',
  proxy: '反代监听会关闭,所有站点将无法访问。',
  acme: '证书不再自动续期,到期后 HTTPS 访问会报错。',
  easytier: '本机运行的组网会断开,通过它访问的其他网络将无法连接。',
}

function Features() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['features'], queryFn: () => api<{ features: Feature[] }>('/api/features') })
  const { confirm: ask, confirmNode } = useConfirm()
  const toggle = useMutation({
    mutationFn: (f: Feature) => api<{ features: Feature[] }>(`/api/features/${encodeURIComponent(f.name)}`, { method: 'PUT', body: { enabled: !f.enabled } }),
    onSuccess: (data, f) => {
      qc.setQueryData(['features'], data)
      qc.invalidateQueries()
      toast.success(`${f.label}已${f.enabled ? '关闭' : '开启'}`)
    },
    onError: (e: Error) => toast.error(e.message),
  })
  // 关闭仍有条目在运行的功能会中断服务,先确认;打开不影响任何东西,直接执行
  async function flip(f: Feature) {
    const active = f.active ?? 0
    if (f.enabled && active > 0) {
      const name = f.label || f.name
      const ok = await ask({
        title: `关闭${name}?`,
        body: `当前有 ${active} ${FEATURE_UNITS[f.name] ?? '项'}正在运行。${FEATURE_EFFECTS[f.name] ?? ''}配置会保留,重新打开即可恢复。`,
        confirmLabel: '关闭',
        danger: true,
      })
      if (!ok) return
    }
    toggle.mutate(f)
  }
  return (
    <div className="grid gap-3">
      {confirmNode}
      <p className="text-sm text-muted">关闭后已有配置会保留,重新打开即可继续使用。</p>
      <Card className="divide-y divide-border">
        {(q.data?.features ?? []).map((f) => (
          <div key={f.name} className="flex items-center gap-4 px-4 py-3">
            <div className="min-w-0 flex-1">
              <Link to={FEATURE_PAGES[f.name] ?? '/'} className="font-medium hover:text-accent">
                {f.label || f.name}
              </Link>
              <p className="text-sm text-muted">{FEATURE_HINTS[f.name] ?? ''}</p>
            </div>
            <span className="hidden text-sm text-muted sm:inline">
              {f.enabled ? (f.active ? `运行中 · ${f.active} ${FEATURE_UNITS[f.name] ?? '项'}` : '已开启') : '已关闭'}
            </span>
            <Switch checked={f.enabled} disabled={toggle.isPending} aria-label={`${f.label || f.name}功能开关`} onCheckedChange={() => void flip(f)} />
          </div>
        ))}
        {q.isLoading && <p className="px-4 py-3 text-sm text-muted">正在读取…</p>}
      </Card>
    </div>
  )
}

interface AccountInfo {
  username: string
  editable: boolean
}

function Account() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['account'], queryFn: () => api<AccountInfo>('/api/account') })
  const [username, setUsername] = useState('')
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [confirmNext, setConfirmNext] = useState('')
  const [error, setError] = useState<{ field: string; text: string } | null>(null)
  useEffect(() => {
    if (q.data) setUsername(q.data.username)
  }, [q.data])
  const save = useMutation({
    mutationFn: () =>
      api<{ username: string }>('/api/account', { method: 'PUT', body: { username: username.trim(), new_password: next, current_password: current } }),
    onSuccess: () => {
      setCurrent('')
      setNext('')
      setConfirmNext('')
      toast.success('已保存,新的账号和密码立即生效')
      // 服务端已换发新会话,会话级 CSRF 随之改变
      qc.invalidateQueries({ queryKey: ['account'] })
      qc.invalidateQueries({ queryKey: ['session'] })
    },
    onError: (e: Error) => setError({ field: 'current', text: e.message }),
  })
  const editable = q.data?.editable ?? false

  function submit(e: FormEvent) {
    e.preventDefault()
    const name = username.trim()
    if (!name) return setError({ field: 'username', text: '请填写账号' })
    if (!current) return setError({ field: 'current', text: '请填写当前密码' })
    if (next !== confirmNext) return setError({ field: 'confirm', text: '两次输入的新密码不一致' })
    if (next && [...next].length < 6) return setError({ field: 'next', text: '新密码至少 6 个字符' })
    if (!next && name === q.data?.username) return setError({ field: 'username', text: '账号和密码都没有变化' })
    setError(null)
    save.mutate()
  }
  const err = (field: string) => (error?.field === field ? error.text : undefined)

  return (
    <Card className="max-w-xl p-5">
      <h2 className="font-semibold">登录账号</h2>
      <p className="mt-1 text-sm text-muted">
        {q.data && !editable ? '当前运行方式不支持在网页修改账号,请修改启动环境变量后重启。' : '保存后立即生效:当前浏览器保持登录,其他设备需要重新登录。'}
      </p>
      <form onSubmit={submit} className="mt-4 grid gap-4" noValidate>
        <Field label="账号" error={err('username')}>
          <Input
            name="username"
            autoComplete="username"
            autoCapitalize="none"
            spellCheck={false}
            maxLength={64}
            disabled={!editable}
            value={username}
            onChange={(e) => setUsername(e.target.value)}
          />
        </Field>
        <Field
          label="当前密码"
          error={err('current')}
          hint="修改前需验证当前密码;忘记密码时,删除数据目录里的 rules.json.admin.json 并重启,即恢复为初始账号和密码。"
        >
          <Input
            name="current_password"
            type="password"
            autoComplete="current-password"
            maxLength={1024}
            disabled={!editable}
            value={current}
            onChange={(e) => setCurrent(e.target.value)}
          />
        </Field>
        <Field label="新密码" error={err('next')} hint="留空则不修改密码;至少 6 个字符。">
          <Input
            name="new_password"
            type="password"
            autoComplete="new-password"
            maxLength={1024}
            disabled={!editable}
            value={next}
            onChange={(e) => setNext(e.target.value)}
          />
        </Field>
        <Field label="确认新密码" error={err('confirm')}>
          <Input
            name="confirm_password"
            type="password"
            autoComplete="new-password"
            maxLength={1024}
            disabled={!editable}
            value={confirmNext}
            onChange={(e) => setConfirmNext(e.target.value)}
          />
        </Field>
        <div>
          <Button type="submit" variant="primary" disabled={!editable} loading={save.isPending}>
            保存
          </Button>
        </div>
      </form>
    </Card>
  )
}

type Tab = 'features' | 'proxies' | 'access' | 'account'

export default function SettingsPage() {
  const [params, setParams] = useSearchParams()
  const requested = params.get('tab')
  const tab: Tab = requested === 'account' || requested === 'access' || requested === 'proxies' ? requested : 'features'
  return (
    <div className="mx-auto grid w-full max-w-4xl gap-4 p-4 sm:p-6">
      <TopBar title="设置" desc="开启或关闭各项功能,管理下载代理、访问端口和登录账号。" />
      <Tabs
        id="settings"
        value={tab}
        onChange={(v) => setParams(v === 'features' ? {} : { tab: v }, { replace: true })}
        items={[
          { value: 'features', label: '功能开关' },
          { value: 'proxies', label: '下载代理' },
          { value: 'access', label: '访问端口' },
          { value: 'account', label: '账号' },
        ]}
      />
      <div role="tabpanel" id={`settings-${tab}`} aria-labelledby={`settings-tab-${tab}`}>
        {tab === 'features' ? <Features /> : tab === 'proxies' ? <ProxySettings /> : tab === 'access' ? <AccessSettings /> : <Account />}
      </div>
    </div>
  )
}
