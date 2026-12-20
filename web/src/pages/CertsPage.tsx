import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus, ScrollText } from 'lucide-react'
import { useEffect, useMemo, useState, type FormEvent } from 'react'
import { useSearchParams } from 'react-router-dom'
import { toast } from 'sonner'
import { Badge, Button, Card, DISCARD_CONFIRM, Dialog, Field, Input, Select, Switch, Textarea, TopBar, cn, useConfirm } from '@star/ui'
import { Check, EmptyState, FeatureOff, LogView, StatusBadge, type LogEvent } from '../components/common'
import { Tabs } from '../components/Tabs'
import { api } from '../lib/api'
import { formatClock } from '../lib/format'

// ───── 接口数据(GET /api/acme)─────

interface Settings {
  enabled: boolean
  email: string
  accept_tos: boolean
  ca: string
  directory_url?: string
  dns_provider: string
  cloudflare_token_set: boolean
  renew_before_days: number
  check_interval_hours: number
}
interface Cert {
  id: string
  domains: string[]
  challenge: string
  enabled: boolean
}
interface CertView {
  cert: Cert
  status: {
    state: string
    not_before?: string
    not_after?: string
    issuer?: string
    last_error?: string
    last_attempt?: string
    next_renew?: string
    serial?: string
  }
}
interface AcmeData {
  csrf: string
  settings: Settings
  certs: CertView[]
  disabled?: boolean
}

type Tone = 'neutral' | 'accent' | 'success' | 'danger' | 'warning'
const STATES: Record<string, [string, Tone]> = {
  pending: ['待签发', 'neutral'],
  issuing: ['签发中', 'accent'],
  valid: ['有效', 'success'],
  error: ['失败', 'danger'],
}
const CHALLENGES: Record<string, string> = { 'http-01': 'http-01 验证', 'dns-01': 'dns-01 验证' }
const HOST = /^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i
const certPath = (id: string) => `/api/acme/certs/${encodeURIComponent(id)}`
const lines = (text: string) =>
  text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
const dateTime = new Intl.DateTimeFormat('zh-CN', { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' })
const fullDate = (v?: string) => (v && !v.startsWith('0001-') && !Number.isNaN(Date.parse(v)) ? dateTime.format(new Date(v)) : '')

function expiry(notAfter?: string): [string, Tone | undefined] {
  const when = fullDate(notAfter)
  if (!when) return ['—', undefined]
  const days = Math.floor((Date.parse(notAfter!) - Date.now()) / 86400000)
  if (days < 0) return [`${when}(已过期)`, 'danger']
  if (days === 0) return [`${when}(今天到期)`, 'warning']
  return [`${when}(剩余 ${days} 天)`, days <= 14 ? 'warning' : undefined]
}

export default function CertsPage() {
  const [params, setParams] = useSearchParams()
  const tab = params.get('tab') === 'settings' ? 'settings' : 'certs'
  const q = useQuery({ queryKey: ['acme'], queryFn: () => api<AcmeData>('/api/acme'), refetchInterval: 3000 })
  const [logs, setLogs] = useState(false)
  return (
    <div className="mx-auto grid w-full max-w-6xl gap-4 p-4 sm:p-6">
      <TopBar
        title="证书"
        desc="通过 ACME(如 Let's Encrypt)自动签发和续期 HTTPS 证书,反向代理会自动使用。"
        actions={
          q.data && !q.data.disabled ? (
            <Button variant="ghost" size="sm" onClick={() => setLogs(true)}>
              <ScrollText className="size-4" />
              运行日志
            </Button>
          ) : undefined
        }
      />
      {q.data?.disabled ? (
        <FeatureOff name="acme" label="ACME 自动证书" />
      ) : (
        <>
          <Tabs
            id="certs"
            value={tab}
            onChange={(v) => setParams(v === 'certs' ? {} : { tab: v }, { replace: true })}
            items={[
              { value: 'certs', label: '证书列表' },
              { value: 'settings', label: 'ACME 设置' },
            ]}
          />
          {tab === 'certs' ? (
            <Certs q={q} onSettings={() => setParams({ tab: 'settings' }, { replace: true })} />
          ) : q.data ? (
            <SettingsForm data={q.data} />
          ) : null}
        </>
      )}
      <AcmeLogs open={logs} onClose={() => setLogs(false)} />
    </div>
  )
}

function AcmeLogs({ open, onClose }: { open: boolean; onClose: () => void }) {
  const logs = useQuery({
    queryKey: ['acme-logs'],
    queryFn: () => api<{ events: LogEvent[] | null }>('/api/acme/logs'),
    enabled: open,
    refetchInterval: 3000,
  })
  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()} title="运行日志" description="ACME 自动证书" className="max-w-2xl">
      <LogView
        events={logs.data ? (logs.data.events ?? []) : undefined}
        kinds={{}}
        loading={logs.isLoading}
        error={logs.error?.message}
        onReload={() => void logs.refetch()}
        reloading={logs.isFetching}
      />
    </Dialog>
  )
}

// ───── 证书列表 ─────

function Certs({ q, onSettings }: { q: ReturnType<typeof useQuery<AcmeData>>; onSettings: () => void }) {
  const qc = useQueryClient()
  const [busy, setBusy] = useState<string | null>(null)
  const [editor, setEditor] = useState<{ key: number; cert: Cert | null; open: boolean }>({ key: 0, cert: null, open: false })
  const { confirm: ask, confirmNode } = useConfirm()
  const data = q.data
  const certs = data?.certs ?? []
  const openEditor = (cert: Cert | null) => setEditor((e) => ({ key: e.key + 1, cert, open: true }))

  async function act(cert: Cert, kind: 'toggle' | 'run' | 'delete') {
    if (kind === 'delete') {
      const ok = await ask({
        title: '删除证书',
        body: `将删除自动证书「${(cert.domains ?? []).join('、')}」及其已签发的证书文件,此操作无法撤销。`,
        confirmLabel: '删除证书',
        danger: true,
      })
      if (!ok) return
    }
    setBusy(cert.id)
    try {
      if (kind === 'toggle') await api(certPath(cert.id), { method: 'PATCH', body: { enabled: !cert.enabled } })
      else if (kind === 'run') await api(`${certPath(cert.id)}/run`, { method: 'POST', timeout: 30000 })
      else await api(certPath(cert.id), { method: 'DELETE' })
      toast.success(kind === 'run' ? '已触发签发 / 续期,请稍候查看状态' : kind === 'delete' ? '已删除证书' : cert.enabled ? '已停用证书' : '已启用证书')
      await qc.invalidateQueries({ queryKey: ['acme'] })
    } catch (e) {
      toast.error((e as Error).message)
    } finally {
      setBusy(null)
    }
  }

  const s = data?.settings
  return (
    <>
      {s && !s.enabled && (
        <p className="flex flex-wrap items-center gap-2 rounded-xl bg-warning-soft px-4 py-2.5 text-sm text-warning">
          自动签发未启用:已有证书继续使用,但不会签发或续期。
          <button type="button" className="font-medium underline underline-offset-2" onClick={onSettings}>
            前往 ACME 设置
          </button>
        </p>
      )}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm text-muted">{data ? `共 ${certs.length} 张证书` : ''}</p>
        <Button variant="primary" onClick={() => openEditor(null)} disabled={!data}>
          <Plus className="size-4" />
          添加证书
        </Button>
      </div>
      {certs.length > 0 ? (
        <div className="grid gap-3 lg:grid-cols-2">
          {certs.map((v) => (
            <CertCard
              key={v.cert.id}
              view={v}
              busy={busy === v.cert.id}
              onToggle={() => void act(v.cert, 'toggle')}
              onRun={() => void act(v.cert, 'run')}
              onEdit={() => openEditor(v.cert)}
              onDelete={() => void act(v.cert, 'delete')}
            />
          ))}
        </div>
      ) : (
        <Card>
          {!data ? (
            <EmptyState
              title={q.isError ? '暂时无法读取证书' : '正在加载证书'}
              desc={q.isError ? '管理服务连接中断,页面会自动重试。' : undefined}
              action={q.isError ? <Button onClick={() => void q.refetch()}>立即重试</Button> : undefined}
            />
          ) : (
            <EmptyState
              title="还没有自动证书"
              desc="添加域名后会自动签发证书并在到期前续期,反向代理中匹配该域名的站点会自动使用。"
              action={
                <Button variant="primary" onClick={() => openEditor(null)}>
                  添加证书
                </Button>
              }
            />
          )}
        </Card>
      )}
      {editor.key > 0 && (
        <CertEditor
          key={editor.key}
          open={editor.open}
          onOpenChange={(open) => setEditor((e) => ({ ...e, open }))}
          cert={editor.cert}
          onSaved={() => void qc.invalidateQueries({ queryKey: ['acme'] })}
        />
      )}
      {confirmNode}
    </>
  )
}

function CertCard({
  view,
  busy,
  onToggle,
  onRun,
  onEdit,
  onDelete,
}: {
  view: CertView
  busy: boolean
  onToggle: () => void
  onRun: () => void
  onEdit: () => void
  onDelete: () => void
}) {
  const { cert, status: st } = view
  const domains = cert.domains ?? []
  const label = domains[0] ? domains[0] + (domains.length > 1 ? ` 等 ${domains.length} 个域名` : '') : '(无域名)'
  const [stateLabel, tone] = cert.enabled ? (STATES[st?.state] ?? [st?.state || '待签发', 'neutral' as Tone]) : ['已停用', 'neutral' as Tone]
  const [exp, expTone] = expiry(st?.not_after)
  const issuing = st?.state === 'issuing'
  const facts: [string, string, string?][] = [
    ['有效期至', exp, expTone === 'danger' ? 'text-danger' : expTone === 'warning' ? 'text-warning' : undefined],
    ['颁发者', st?.issuer ? st.issuer + (st.serial ? `(序列号 ${st.serial})` : '') : '—', 'break-all'],
    ['下次续期', fullDate(st?.next_renew) || '—'],
    ['最近尝试', formatClock(st?.last_attempt) || '—'],
  ]
  return (
    <Card className="grid content-start gap-3 p-4">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 className="truncate font-semibold">{label}</h3>
          <p className="text-xs text-muted">{CHALLENGES[cert.challenge] ?? cert.challenge}</p>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <StatusBadge label={stateLabel} tone={tone} />
          <Switch checked={cert.enabled} disabled={busy} onCheckedChange={onToggle} aria-label={`启用「${label}」`} />
        </div>
      </div>
      <div className="flex flex-wrap gap-1.5">
        {domains.map((x) => (
          <span key={x} className="rounded-md bg-surface-2 px-2 py-0.5 font-mono text-[12px]">
            {x}
          </span>
        ))}
      </div>
      <dl className="grid grid-cols-[5rem_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-sm">
        {facts.map(([k, v, cls]) => (
          <div key={k} className="contents">
            <dt className="text-muted">{k}</dt>
            <dd className={cn('min-w-0 break-words', cls)}>{v}</dd>
          </div>
        ))}
        {st?.last_error && (
          <div className="contents">
            <dt className="text-muted">最近错误</dt>
            <dd className="min-w-0 break-words text-danger">{st.last_error}</dd>
          </div>
        )}
      </dl>
      <div className="flex flex-wrap gap-2 border-t border-border pt-3">
        <Button size="sm" variant="soft" onClick={onRun} disabled={busy || issuing} aria-label={`签发「${label}」`}>
          {issuing ? '签发中…' : st?.state === 'valid' ? '立即续期' : '立即签发'}
        </Button>
        <Button size="sm" onClick={onEdit} disabled={busy} aria-label={`编辑「${label}」`}>
          编辑
        </Button>
        <Button size="sm" variant="ghost" className="ml-auto text-danger" onClick={onDelete} disabled={busy} aria-label={`删除「${label}」`}>
          删除
        </Button>
      </div>
    </Card>
  )
}

function CertEditor({ open, onOpenChange, cert, onSaved }: { open: boolean; onOpenChange: (open: boolean) => void; cert: Cert | null; onSaved: () => void }) {
  const [initial] = useState(() => ({ domains: (cert?.domains ?? []).join('\n'), challenge: cert?.challenge || 'http-01', enabled: cert?.enabled ?? true }))
  const [d, setD] = useState(initial)
  const [error, setError] = useState('')
  const { confirm: ask, confirmNode } = useConfirm()
  const dirty = useMemo(() => JSON.stringify(d) !== JSON.stringify(initial), [d, initial])
  const wildcard = lines(d.domains).some((l) => l.startsWith('*.'))
  const challenge = wildcard ? 'dns-01' : d.challenge
  const save = useMutation({
    mutationFn: (body: Record<string, unknown>) => api(cert ? certPath(cert.id) : '/api/acme/certs', { method: cert ? 'PUT' : 'POST', body }),
    onSuccess: () => {
      toast.success(cert ? '已保存证书' : '已添加证书')
      onSaved()
      onOpenChange(false)
    },
    onError: (e: Error) => setError(e.message),
  })
  function submit(e: FormEvent) {
    e.preventDefault()
    const domains = lines(d.domains)
    if (domains.length === 0) return setError('请至少填写一个域名。')
    const bad = domains.find((x) => !HOST.test(x) || !x.includes('.') || (x.includes('*') && !x.startsWith('*.')))
    if (bad) return setError(`域名格式不正确:${bad}`)
    if (new Set(domains.map((x) => x.toLowerCase())).size !== domains.length) return setError('域名不能重复。')
    setError('')
    save.mutate({ ...(cert && { id: cert.id }), domains, challenge, enabled: d.enabled })
  }
  async function cancel() {
    if (save.isPending) return
    if (dirty && !(await ask(DISCARD_CONFIRM))) return
    onOpenChange(false)
  }
  const help = wildcard
    ? '包含通配符域名,已自动使用 dns-01 验证;需要在 ACME 设置中配置 Cloudflare API Token。'
    : challenge === 'dns-01'
      ? 'dns-01 通过 DNS 解析记录验证域名所有权,无需开放端口;需要在 ACME 设置中配置 Cloudflare API Token。'
      : 'http-01 需要公网 80 端口可访问,且反向代理的 HTTP 监听已开启;不支持通配符域名。'
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={cert ? '编辑证书' : '添加证书'}
      dirty={dirty}
      busy={save.isPending}
      footer={
        <>
          {error && (
            <p className="mr-auto text-sm text-danger" role="alert">
              {error}
            </p>
          )}
          <Button onClick={() => void cancel()} disabled={save.isPending}>
            取消
          </Button>
          <Button variant="primary" type="submit" form="cert-form" loading={save.isPending}>
            保存证书
          </Button>
        </>
      }
    >
      <form id="cert-form" onSubmit={submit} noValidate className="grid gap-4">
        <Field label="域名" required hint="每行一个域名,支持 *.example.com 通配符;通配符域名只能使用 dns-01 验证。">
          <Textarea
            value={d.domains}
            onChange={(e) => setD({ ...d, domains: e.target.value })}
            rows={4}
            spellCheck={false}
            autoCapitalize="off"
            placeholder={'每行一个,例如\nnas.example.com\n*.home.example.com'}
          />
        </Field>
        <Field label="验证方式" hint={help}>
          <Select
            value={challenge}
            onValueChange={(x) => setD({ ...d, challenge: x })}
            disabled={wildcard}
            options={[
              { value: 'http-01', label: 'http-01(HTTP 验证)' },
              { value: 'dns-01', label: 'dns-01(DNS 验证)' },
            ]}
          />
        </Field>
        <Check checked={d.enabled} onChange={(x) => setD({ ...d, enabled: x })}>
          启用此证书(停用后不再签发与续期)
        </Check>
      </form>
      {confirmNode}
    </Dialog>
  )
}

// ───── ACME 设置 ─────

interface Form {
  enabled: boolean
  email: string
  accept_tos: boolean
  ca: string
  directory_url: string
  dns_provider: string
  cloudflare_token: string
  clear_token: boolean
  renew_before_days: string
  check_interval_hours: string
}
const formFrom = (s: Settings): Form => ({
  enabled: !!s.enabled,
  email: s.email ?? '',
  accept_tos: !!s.accept_tos,
  ca: s.ca || 'letsencrypt',
  directory_url: s.directory_url ?? '',
  dns_provider: s.dns_provider || 'cloudflare',
  cloudflare_token: '',
  clear_token: false,
  renew_before_days: s.renew_before_days ? String(s.renew_before_days) : '',
  check_interval_hours: s.check_interval_hours ? String(s.check_interval_hours) : '',
})

function SettingsForm({ data }: { data: AcmeData }) {
  const qc = useQueryClient()
  const [d, setD] = useState<Form>(() => formFrom(data.settings))
  const [dirty, setDirty] = useState(false)
  const [error, setError] = useState('')
  useEffect(() => {
    if (!dirty) setD(formFrom(data.settings))
  }, [data.settings, dirty])
  const set = <K extends keyof Form>(k: K, v: Form[K]) => {
    setD((p) => ({ ...p, [k]: v }))
    setDirty(true)
    setError('')
  }
  const save = useMutation({
    mutationFn: (body: Record<string, unknown>) => api<{ settings: Settings }>('/api/acme/settings', { method: 'PUT', body }),
    onSuccess: (r) => {
      qc.setQueryData<AcmeData>(['acme'], (old) => old && { ...old, settings: r.settings })
      setDirty(false)
      toast.success('设置已保存')
    },
    onError: (e: Error) => setError(e.message),
  })
  const tokenSet = data.settings.cloudflare_token_set
  const clearing = tokenSet && d.clear_token

  function submit(e: FormEvent) {
    e.preventDefault()
    const email = d.email.trim()
    const directory = d.directory_url.trim()
    const int = (v: string, label: string) => {
      if (!/^\d+$/.test(v.trim()) || Number(v) < 1) throw new Error(`${label}须为不小于 1 的整数。`)
      return Number(v)
    }
    try {
      if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Error('邮箱格式不正确。')
      if (d.ca === 'custom') {
        if (!directory) throw new Error('请填写自定义 CA 目录地址。')
        try {
          const u = new URL(directory)
          if (!/^https?:$/.test(u.protocol) || !u.hostname) throw new Error()
        } catch {
          throw new Error('自定义 CA 目录地址须为有效的 http(s) URL。')
        }
      }
      if (d.enabled && !email) throw new Error('启用自动签发前请填写邮箱。')
      if (d.enabled && !d.accept_tos) throw new Error('启用自动签发前需同意证书颁发机构的服务条款。')
      const body: Record<string, unknown> = {
        enabled: d.enabled,
        email,
        accept_tos: d.accept_tos,
        ca: d.ca,
        directory_url: d.ca === 'custom' ? directory : '',
        dns_provider: d.dns_provider || 'cloudflare',
        renew_before_days: int(d.renew_before_days, '提前续期天数'),
        check_interval_hours: int(d.check_interval_hours, '检查间隔'),
      }
      // Token:省略 = 保留;"" = 清除;有值 = 重设
      const typed = d.cloudflare_token.trim()
      if (clearing) body.cloudflare_token = ''
      else if (typed) body.cloudflare_token = typed
      save.mutate(body)
    } catch (err) {
      setError((err as Error).message)
    }
  }

  return (
    <Card className="max-w-3xl p-5">
      <form onSubmit={submit} noValidate className="grid gap-4">
        <Check checked={d.enabled} onChange={(x) => set('enabled', x)}>
          启用自动签发
        </Check>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="邮箱" hint="用于注册 ACME 账户,证书到期或出错时 CA 会通知该邮箱。">
            <Input
              value={d.email}
              onChange={(e) => set('email', e.target.value)}
              type="email"
              autoComplete="off"
              spellCheck={false}
              placeholder="admin@example.com"
            />
          </Field>
          <Field label="证书颁发机构(CA)" hint="测试环境签发的证书不受浏览器信任,但有宽松的频率限制;验证流程无误后再切换到正式环境。">
            <Select
              value={d.ca}
              onValueChange={(x) => set('ca', x)}
              options={[
                { value: 'letsencrypt', label: "Let's Encrypt(正式环境)" },
                { value: 'letsencrypt_staging', label: "Let's Encrypt 测试环境", hint: 'staging,推荐先用它验证' },
                { value: 'custom', label: '自定义 CA' },
              ]}
            />
          </Field>
        </div>
        {d.ca === 'custom' && (
          <Field label="自定义 CA 目录地址">
            <Input
              value={d.directory_url}
              onChange={(e) => set('directory_url', e.target.value)}
              inputMode="url"
              autoComplete="off"
              spellCheck={false}
              placeholder="https://acme.example.com/directory"
            />
          </Field>
        )}
        <Check checked={d.accept_tos} onChange={(x) => set('accept_tos', x)}>
          我同意所选证书颁发机构的服务条款
        </Check>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="DNS 服务商(dns-01 验证)">
            <Select value={d.dns_provider} onValueChange={(x) => set('dns_provider', x)} options={[{ value: 'cloudflare', label: 'Cloudflare' }]} />
          </Field>
          <div className="grid content-start gap-2">
            <Field label="Cloudflare API Token" hint="需要 Zone:DNS:Edit 与 Zone:Zone:Read 权限。dns-01 验证(含通配符证书)必需。">
              <Input
                value={d.cloudflare_token}
                onChange={(e) => set('cloudflare_token', e.target.value)}
                type="password"
                maxLength={512}
                autoComplete="new-password"
                disabled={clearing}
                placeholder={clearing ? '保存后将清除已保存的 Token' : tokenSet ? '已设置,留空保留' : ''}
              />
            </Field>
            {tokenSet && (
              <Check checked={d.clear_token} onChange={(x) => set('clear_token', x)}>
                清除已保存的 Token
              </Check>
            )}
          </div>
          <Field label="提前续期天数">
            <Input
              value={d.renew_before_days}
              onChange={(e) => set('renew_before_days', e.target.value)}
              type="number"
              min={1}
              inputMode="numeric"
              placeholder="30"
            />
          </Field>
          <Field label="检查间隔(小时)">
            <Input
              value={d.check_interval_hours}
              onChange={(e) => set('check_interval_hours', e.target.value)}
              type="number"
              min={1}
              inputMode="numeric"
              placeholder="12"
            />
          </Field>
        </div>
        <p className="text-xs text-muted">「启用自动签发」关闭时,已有证书仍会继续使用,但不会签发或续期。</p>
        {error && (
          <p className="text-sm text-danger" role="alert">
            {error}
          </p>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="primary" type="submit" disabled={!dirty} loading={save.isPending}>
            保存设置
          </Button>
          {dirty && (
            <Button
              onClick={() => {
                setD(formFrom(data.settings))
                setDirty(false)
                setError('')
              }}
            >
              撤销修改
            </Button>
          )}
          {tokenSet && !dirty && <Badge tone="success">Cloudflare Token 已保存</Badge>}
        </div>
      </form>
    </Card>
  )
}
