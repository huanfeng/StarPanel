import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus, ScrollText } from 'lucide-react'
import { useEffect, useMemo, useState, type FormEvent, type ReactNode } from 'react'
import { useSearchParams } from 'react-router-dom'
import { toast } from 'sonner'
import { Badge, Button, Card, DISCARD_CONFIRM, Dialog, Field, Input, Switch, Textarea, TopBar, cn, useConfirm } from '@star/ui'
import { Check, EmptyState, FeatureOff, LogView, Section, StatusBadge, type LogEvent } from '../components/common'
import { Tabs } from '../components/Tabs'
import { api } from '../lib/api'
import { formatClock } from '../lib/format'

// ───── 接口数据(GET /api/proxy)─────

interface Settings {
  http_listen: string
  https_listen: string
  listen_ipv6: boolean
  redirect_http_to_https: boolean
  default_cert_file: string
  default_key_file: string
}
interface Listener {
  name: string
  network: string
  addr: string
  state: string
  error?: string
}
interface Site {
  id: string
  name: string
  enabled: boolean
  hosts: string[]
  path_prefix: string
  upstream: string
  upstream_insecure_skip_verify: boolean
  strip_prefix: boolean
  preserve_host: boolean
  request_headers: Record<string, string> | null
  response_headers: Record<string, string> | null
  tls: { cert_file: string; key_file: string }
  access: { allow_cidrs: string[] | null; deny_cidrs: string[] | null; basic_auth: { username: string; password_set: boolean } | null }
}
interface SiteView {
  site: Site
  status: { requests: number; errors: number; last_error?: string; last_error_at?: string; last_access_at?: string }
}
interface ProxyData {
  csrf: string
  settings: Settings
  status: { listeners: Listener[] | null }
  sites: SiteView[]
  disabled?: boolean
}

const sitePath = (id: string) => `/api/proxy/sites/${encodeURIComponent(id)}`
const lines = (text: string) =>
  text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)

export default function ProxyPage() {
  const [params, setParams] = useSearchParams()
  const tab = params.get('tab') === 'settings' ? 'settings' : 'sites'
  const q = useQuery({ queryKey: ['proxy'], queryFn: () => api<ProxyData>('/api/proxy'), refetchInterval: 3000 })
  const [logs, setLogs] = useState(false)
  return (
    <div className="mx-auto grid w-full max-w-6xl gap-4 p-4 sm:p-6">
      <TopBar
        title="反向代理"
        desc="按域名和路径把 HTTP/HTTPS 请求转发到内网服务,支持访问控制、Basic Auth 与请求头改写。"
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
        <FeatureOff name="proxy" label="反向代理" />
      ) : (
        <>
          <Tabs
            id="proxy"
            value={tab}
            onChange={(v) => setParams(v === 'sites' ? {} : { tab: v }, { replace: true })}
            items={[
              { value: 'sites', label: '站点列表' },
              { value: 'settings', label: '监听与证书' },
            ]}
          />
          {tab === 'sites' ? <Sites q={q} /> : q.data ? <SettingsForm data={q.data} /> : null}
        </>
      )}
      <ProxyLogs open={logs} onClose={() => setLogs(false)} />
    </div>
  )
}

function ProxyLogs({ open, onClose }: { open: boolean; onClose: () => void }) {
  const logs = useQuery({
    queryKey: ['proxy-logs'],
    queryFn: () => api<{ events: LogEvent[] | null }>('/api/proxy/logs'),
    enabled: open,
    refetchInterval: 3000,
  })
  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()} title="运行日志" description="反向代理" className="max-w-2xl">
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

// ───── 站点 ─────

function Sites({ q }: { q: ReturnType<typeof useQuery<ProxyData>> }) {
  const qc = useQueryClient()
  const [busy, setBusy] = useState<string | null>(null)
  const [editor, setEditor] = useState<{ key: number; site: Site | null; open: boolean }>({ key: 0, site: null, open: false })
  const { confirm: ask, confirmNode } = useConfirm()
  const data = q.data
  const sites = data?.sites ?? []
  const openEditor = (site: Site | null) => setEditor((e) => ({ key: e.key + 1, site, open: true }))

  async function act(site: Site, kind: 'toggle' | 'delete') {
    if (kind === 'delete') {
      const ok = await ask({ title: '删除站点', body: `将删除站点「${site.name}」,此操作无法撤销。`, confirmLabel: '删除站点', danger: true })
      if (!ok) return
    }
    setBusy(site.id)
    try {
      if (kind === 'toggle') await api(sitePath(site.id), { method: 'PATCH', body: { enabled: !site.enabled } })
      else await api(sitePath(site.id), { method: 'DELETE' })
      toast.success(kind === 'delete' ? '已删除站点' : site.enabled ? '已停用站点' : '已启用站点')
      await qc.invalidateQueries({ queryKey: ['proxy'] })
    } catch (e) {
      toast.error((e as Error).message)
    } finally {
      setBusy(null)
    }
  }

  const listeners = data?.status.listeners ?? []
  const failed = listeners.filter((l) => l.state === 'error')
  return (
    <>
      {failed.length > 0 && (
        <p className="rounded-xl bg-danger-soft px-4 py-2.5 text-sm text-danger">
          {failed.map((l) => `${l.name.toUpperCase()} ${l.addr} 监听失败${l.error ? `:${l.error}` : ''}`).join(';')}
        </p>
      )}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm text-muted">
          {data ? `共 ${sites.length} 个站点` : ''}
          {listeners.length > 0 && (
            <span className="ml-2">
              ·{' '}
              {listeners
                .filter((l) => l.state === 'listening')
                .map((l) => `${l.name.toUpperCase()} ${l.addr}`)
                .join('、') || '没有在监听'}
            </span>
          )}
        </p>
        <Button variant="primary" onClick={() => openEditor(null)} disabled={!data}>
          <Plus className="size-4" />
          添加站点
        </Button>
      </div>
      {sites.length > 0 ? (
        <div className="grid gap-3 lg:grid-cols-2">
          {sites.map((v) => (
            <SiteCard
              key={v.site.id}
              view={v}
              busy={busy === v.site.id}
              onToggle={() => void act(v.site, 'toggle')}
              onEdit={() => openEditor(v.site)}
              onDelete={() => void act(v.site, 'delete')}
            />
          ))}
        </div>
      ) : (
        <Card>
          {!data ? (
            <EmptyState
              title={q.isError ? '暂时无法读取站点' : '正在加载站点'}
              desc={q.isError ? '管理服务连接中断,页面会自动重试。' : undefined}
              action={q.isError ? <Button onClick={() => void q.refetch()}>立即重试</Button> : undefined}
            />
          ) : (
            <EmptyState
              title="还没有反代站点"
              desc="添加站点后,访问对应域名的请求会转发到内网服务。"
              action={
                <Button variant="primary" onClick={() => openEditor(null)}>
                  添加站点
                </Button>
              }
            />
          )}
        </Card>
      )}
      {editor.key > 0 && (
        <SiteEditor
          key={editor.key}
          open={editor.open}
          onOpenChange={(open) => setEditor((e) => ({ ...e, open }))}
          site={editor.site}
          onSaved={() => void qc.invalidateQueries({ queryKey: ['proxy'] })}
        />
      )}
      {confirmNode}
    </>
  )
}

function accessSummary(site: Site) {
  const a = site.access ?? {}
  const allow = a.allow_cidrs?.length ?? 0
  const deny = a.deny_cidrs?.length ?? 0
  return [allow ? `白名单 ${allow} 条` : '无白名单', deny ? `黑名单 ${deny} 条` : '无黑名单', a.basic_auth ? 'Basic Auth 已启用' : '无认证'].join(' · ')
}

function SiteCard({
  view,
  busy,
  onToggle,
  onEdit,
  onDelete,
}: {
  view: SiteView
  busy: boolean
  onToggle: () => void
  onEdit: () => void
  onDelete: () => void
}) {
  const { site, status: s } = view
  const lastError = s?.last_error ? `${formatClock(s.last_error_at) ? `${formatClock(s.last_error_at)} · ` : ''}${s.last_error}` : ''
  const facts: [string, ReactNode, string?][] = [
    ['上游', site.upstream + (site.upstream_insecure_skip_verify ? '(跳过证书校验)' : ''), 'font-mono text-[13px]'],
    ['访问控制', accessSummary(site)],
    ['证书', site.tls?.cert_file ? '站点证书' : '默认 / 自动证书'],
    ['请求 / 错误', `${s?.requests ?? 0} / ${s?.errors ?? 0}`],
    ['最近访问', formatClock(s?.last_access_at) || '—'],
  ]
  return (
    <Card className="grid content-start gap-3 p-4">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 className="truncate font-semibold">{site.name}</h3>
          <p className="text-xs text-muted">{site.upstream?.startsWith('https:') ? 'HTTPS 上游' : 'HTTP 上游'}</p>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <StatusBadge label={site.enabled ? '已启用' : '已停用'} tone={site.enabled ? 'success' : 'neutral'} />
          <Switch checked={site.enabled} disabled={busy} onCheckedChange={onToggle} aria-label={`启用「${site.name}」`} />
        </div>
      </div>
      <div className="flex flex-wrap gap-1.5">
        {(site.hosts ?? []).map((h) => (
          <span key={h} className="rounded-md bg-surface-2 px-2 py-0.5 font-mono text-[12px]">
            {h}
            {site.path_prefix}
          </span>
        ))}
      </div>
      <dl className="grid grid-cols-[5.5rem_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-sm">
        {facts.map(([k, v, cls]) => (
          <div key={k} className="contents">
            <dt className="text-muted">{k}</dt>
            <dd className={cn('min-w-0 break-words', cls)}>{v}</dd>
          </div>
        ))}
        {lastError && (
          <div className="contents">
            <dt className="text-muted">最近错误</dt>
            <dd className="min-w-0 break-words text-danger">{lastError}</dd>
          </div>
        )}
      </dl>
      <div className="flex gap-2 border-t border-border pt-3">
        <Button size="sm" onClick={onEdit} disabled={busy} aria-label={`编辑「${site.name}」`}>
          编辑
        </Button>
        <Button size="sm" variant="ghost" className="ml-auto text-danger" onClick={onDelete} disabled={busy} aria-label={`删除「${site.name}」`}>
          删除
        </Button>
      </div>
    </Card>
  )
}

// ───── 站点编辑 ─────

const HOST = /^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i
const CIDR = /^([0-9a-f:.]+)\/(\d{1,3})$/i
const headersText = (h: Record<string, string> | null | undefined) =>
  Object.entries(h ?? {})
    .map(([k, v]) => `${k}: ${v}`)
    .join('\n')

function httpURL(value: string) {
  try {
    const url = new URL(value)
    return (url.protocol === 'https:' || url.protocol === 'http:') && !!url.hostname && !url.username && !url.password
  } catch {
    return false
  }
}
function checkCIDRs(items: string[], label: string) {
  for (const item of items) {
    const m = CIDR.exec(item)
    if (!m || (m[1]!.includes(':') ? Number(m[2]) > 128 : Number(m[2]) > 32)) throw new Error(`${label}格式不正确:${item}(应为如 192.168.1.0/24)。`)
  }
}
function parseHeaderLines(text: string, label: string) {
  const headers: Record<string, string> = {}
  const names = new Set<string>()
  for (const line of lines(text)) {
    const sep = line.indexOf(':')
    const name = line.slice(0, sep).trim()
    if (sep < 1 || !name || /\s/.test(name)) throw new Error(`${label}格式应为「名称: 值」,每行一项。`)
    if (names.has(name.toLowerCase())) throw new Error(`${label}名称不能重复:${name}`)
    names.add(name.toLowerCase())
    headers[name] = line.slice(sep + 1).trim()
  }
  return headers
}

function SiteEditor({ open, onOpenChange, site, onSaved }: { open: boolean; onOpenChange: (open: boolean) => void; site: Site | null; onSaved: () => void }) {
  const [initial] = useState(() => ({
    name: site?.name ?? '',
    enabled: site?.enabled ?? true,
    hosts: (site?.hosts ?? []).join('\n'),
    path_prefix: site?.path_prefix ?? '',
    upstream: site?.upstream ?? '',
    upstream_insecure_skip_verify: !!site?.upstream_insecure_skip_verify,
    strip_prefix: !!site?.strip_prefix,
    preserve_host: !!site?.preserve_host,
    allow_cidrs: (site?.access?.allow_cidrs ?? []).join('\n'),
    deny_cidrs: (site?.access?.deny_cidrs ?? []).join('\n'),
    auth_enabled: !!site?.access?.basic_auth,
    auth_username: site?.access?.basic_auth?.username ?? '',
    auth_password: '',
    request_headers: headersText(site?.request_headers),
    response_headers: headersText(site?.response_headers),
    cert_file: site?.tls?.cert_file ?? '',
    key_file: site?.tls?.key_file ?? '',
  }))
  type D = typeof initial
  const [d, setD] = useState<D>(initial)
  const [error, setError] = useState('')
  const { confirm: ask, confirmNode } = useConfirm()
  const dirty = useMemo(() => JSON.stringify(d) !== JSON.stringify(initial), [d, initial])
  const set = <K extends keyof D>(k: K, v: D[K]) => setD((p) => ({ ...p, [k]: v }))
  const text = (k: keyof D) => ({ value: d[k] as string, onChange: (e: { target: { value: string } }) => set(k, e.target.value as never) })

  const save = useMutation({
    mutationFn: (body: Record<string, unknown>) => api(site ? sitePath(site.id) : '/api/proxy/sites', { method: site ? 'PUT' : 'POST', body }),
    onSuccess: () => {
      toast.success(site ? '已保存站点' : '已添加站点')
      onSaved()
      onOpenChange(false)
    },
    onError: (e: Error) => setError(e.message),
  })

  function build(): Record<string, unknown> {
    const name = d.name.trim()
    if (!name) throw new Error('请输入站点名称。')
    const hosts = lines(d.hosts)
    if (hosts.length === 0) throw new Error('请至少填写一个域名。')
    const bad = hosts.find((h) => !HOST.test(h))
    if (bad) throw new Error(`域名格式不正确:${bad}`)
    if (new Set(hosts.map((h) => h.toLowerCase())).size !== hosts.length) throw new Error('域名不能重复。')
    const prefix = d.path_prefix.trim()
    if (prefix && !prefix.startsWith('/')) throw new Error('路径前缀须以 / 开头。')
    const upstream = d.upstream.trim()
    if (!upstream) throw new Error('请输入上游地址。')
    if (!httpURL(upstream)) throw new Error('上游地址须为有效的 http(s) URL。')
    const allow = lines(d.allow_cidrs)
    const deny = lines(d.deny_cidrs)
    checkCIDRs(allow, '白名单')
    checkCIDRs(deny, '黑名单')
    let basicAuth: Record<string, string> | null = null
    if (d.auth_enabled) {
      const username = d.auth_username.trim()
      if (!username) throw new Error('请填写 Basic Auth 用户名。')
      if (username.includes(':')) throw new Error('Basic Auth 用户名不能包含冒号。')
      if (!d.auth_password && !site?.access?.basic_auth?.password_set) throw new Error('请设置 Basic Auth 密码。')
      basicAuth = { username }
      if (d.auth_password) basicAuth.password = d.auth_password // 省略 = 保留旧密码
    }
    const cert = d.cert_file.trim()
    const key = d.key_file.trim()
    if (Boolean(cert) !== Boolean(key)) throw new Error('站点证书与私钥文件需同时填写,或同时留空。')
    return {
      ...(site && { id: site.id }),
      name,
      enabled: d.enabled,
      hosts,
      path_prefix: prefix,
      upstream,
      upstream_insecure_skip_verify: d.upstream_insecure_skip_verify,
      strip_prefix: d.strip_prefix,
      preserve_host: d.preserve_host,
      request_headers: parseHeaderLines(d.request_headers, '请求头'),
      response_headers: parseHeaderLines(d.response_headers, '响应头'),
      tls: { cert_file: cert, key_file: key },
      access: { allow_cidrs: allow, deny_cidrs: deny, basic_auth: basicAuth },
    }
  }
  function submit(e: FormEvent) {
    e.preventDefault()
    try {
      const body = build()
      setError('')
      save.mutate(body)
    } catch (err) {
      setError((err as Error).message)
    }
  }
  async function cancel() {
    if (save.isPending) return
    if (dirty && !(await ask(DISCARD_CONFIRM))) return
    onOpenChange(false)
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={site ? '编辑站点' : '添加站点'}
      dirty={dirty}
      busy={save.isPending}
      className="max-w-3xl"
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
          <Button variant="primary" type="submit" form="site-form" loading={save.isPending}>
            保存站点
          </Button>
        </>
      }
    >
      <form id="site-form" onSubmit={submit} noValidate className="grid gap-6 md:grid-cols-2">
        <Section title="基本信息">
          <Field label="站点名称" required>
            <Input {...text('name')} maxLength={100} autoComplete="off" placeholder="例如 家里 NAS" />
          </Field>
          <Field label="域名" required hint="每行一个域名,支持 *.example.com 通配。">
            <Textarea {...text('hosts')} rows={3} spellCheck={false} autoCapitalize="off" placeholder={'每行一个,例如\nnas.example.com\n*.home.example.com'} />
          </Field>
          <Field label="路径前缀" hint="以 / 开头;多个站点匹配时,更具体的域名和更长的前缀优先。">
            <Input {...text('path_prefix')} autoComplete="off" spellCheck={false} placeholder="留空表示整个域名,或如 /app" />
          </Field>
          <Check checked={d.enabled} onChange={(x) => set('enabled', x)}>
            启用站点
          </Check>
        </Section>
        <Section title="上游">
          <Field label="上游地址" required>
            <Input {...text('upstream')} inputMode="url" autoComplete="off" spellCheck={false} placeholder="http://192.168.1.10:8080" />
          </Field>
          <Check checked={d.strip_prefix} onChange={(x) => set('strip_prefix', x)}>
            转发时去除路径前缀
          </Check>
          <Check checked={d.preserve_host} onChange={(x) => set('preserve_host', x)}>
            保留客户端原始 Host
          </Check>
          <Check checked={d.upstream_insecure_skip_verify} onChange={(x) => set('upstream_insecure_skip_verify', x)}>
            跳过上游 HTTPS 证书校验
          </Check>
          {d.upstream_insecure_skip_verify && (
            <p className="rounded-lg bg-warning-soft px-3 py-2 text-xs text-warning">
              风险提示:跳过校验后无法识别伪造的上游服务器,仅建议用于自签名证书的内网服务。
            </p>
          )}
        </Section>
        <Section title="访问控制">
          <Field label="白名单 CIDR" hint="留空表示不限制。黑名单优先于白名单;仅按直连客户端 IP 匹配,不读取 X-Forwarded-For。">
            <Textarea {...text('allow_cidrs')} rows={3} spellCheck={false} autoCapitalize="off" placeholder={'每行一个,例如\n192.168.1.0/24'} />
          </Field>
          <Field label="黑名单 CIDR">
            <Textarea {...text('deny_cidrs')} rows={3} spellCheck={false} autoCapitalize="off" placeholder={'每行一个,例如\n203.0.113.0/24'} />
          </Field>
          <Check checked={d.auth_enabled} onChange={(x) => set('auth_enabled', x)}>
            启用 Basic Auth
          </Check>
          {d.auth_enabled && (
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="用户名">
                <Input {...text('auth_username')} maxLength={100} autoComplete="off" />
              </Field>
              <Field label="密码">
                <Input
                  {...text('auth_password')}
                  type="password"
                  maxLength={256}
                  autoComplete="new-password"
                  placeholder={site?.access?.basic_auth?.password_set ? '已设置,留空保留' : ''}
                />
              </Field>
            </div>
          )}
        </Section>
        <Section title="请求头 / 响应头改写">
          <Field label="请求头(发往上游)">
            <Textarea {...text('request_headers')} rows={3} spellCheck={false} autoCapitalize="off" placeholder={'每行一个,例如\nX-Real-Env: home'} />
          </Field>
          <Field label="响应头(返回客户端)" hint="每行「Name: Value」,同名将覆盖原有值。">
            <Textarea {...text('response_headers')} rows={3} spellCheck={false} autoCapitalize="off" placeholder={'每行一个,例如\nX-Frame-Options: DENY'} />
          </Field>
        </Section>
        <Section title="站点证书" className="md:col-span-2">
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="证书文件">
              <Input {...text('cert_file')} autoComplete="off" spellCheck={false} placeholder="/certs/site.pem" />
            </Field>
            <Field label="私钥文件">
              <Input {...text('key_file')} autoComplete="off" spellCheck={false} placeholder="/certs/site.key" />
            </Field>
          </div>
          <p className="-mt-2 text-xs leading-relaxed text-muted">
            留空使用默认证书或自动证书;证书与私钥需同时填写。开启 ACME 并为该域名签发证书后,留空即可自动使用。
          </p>
        </Section>
      </form>
      {confirmNode}
    </Dialog>
  )
}

// ───── 全局设置 ─────

function SettingsForm({ data }: { data: ProxyData }) {
  const qc = useQueryClient()
  const [d, setD] = useState<Settings>(data.settings)
  const [dirty, setDirty] = useState(false)
  const [error, setError] = useState('')
  // 未修改时跟随服务端最新值
  useEffect(() => {
    if (!dirty) setD(data.settings)
  }, [data.settings, dirty])
  const set = <K extends keyof Settings>(k: K, v: Settings[K]) => {
    setD((p) => ({ ...p, [k]: v }))
    setDirty(true)
    setError('')
  }
  const save = useMutation({
    mutationFn: (body: Settings) => api<{ settings: Settings; status: ProxyData['status'] }>('/api/proxy/settings', { method: 'PUT', body }),
    onSuccess: (r) => {
      qc.setQueryData<ProxyData>(['proxy'], (old) => old && { ...old, settings: r.settings, status: r.status })
      setDirty(false)
      const failed = (r.status?.listeners ?? []).some((l) => l.state === 'error')
      if (failed) toast.error('设置已保存,但部分监听启动失败,请查看监听状态')
      else toast.success('设置已保存')
    },
    onError: (e: Error) => setError(e.message),
  })
  const reload = useMutation({
    mutationFn: () => api<{ status: ProxyData['status'] }>('/api/proxy/reload', { method: 'POST' }),
    onSuccess: (r) => {
      qc.setQueryData<ProxyData>(['proxy'], (old) => old && { ...old, status: r.status })
      toast.success('已重试监听并重载证书')
    },
    onError: (e: Error) => toast.error(e.message),
  })
  function submit(e: FormEvent) {
    e.preventDefault()
    const body = {
      ...d,
      http_listen: d.http_listen.trim(),
      https_listen: d.https_listen.trim(),
      default_cert_file: d.default_cert_file.trim(),
      default_key_file: d.default_key_file.trim(),
    }
    for (const [label, addr] of [
      ['HTTP', body.http_listen],
      ['HTTPS', body.https_listen],
    ] as const) {
      if (addr && !/^(\[[0-9a-fA-F:.]+\]|[^\s:]*):\d{1,5}$/.test(addr)) return setError(`${label} 监听地址格式应为 地址:端口,例如 0.0.0.0:80。`)
    }
    if (Boolean(body.default_cert_file) !== Boolean(body.default_key_file)) return setError('默认证书与私钥文件需同时填写,或同时留空。')
    save.mutate(body)
  }
  const listeners = data.status.listeners ?? []
  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
      <Card className="p-5">
        <form onSubmit={submit} noValidate className="grid gap-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="HTTP 监听地址" hint="留空则不监听该协议。">
              <Input
                value={d.http_listen}
                onChange={(e) => set('http_listen', e.target.value)}
                autoComplete="off"
                spellCheck={false}
                placeholder="0.0.0.0:80"
              />
            </Field>
            <Field label="HTTPS 监听地址">
              <Input
                value={d.https_listen}
                onChange={(e) => set('https_listen', e.target.value)}
                autoComplete="off"
                spellCheck={false}
                placeholder="0.0.0.0:443"
              />
            </Field>
          </div>
          <Check checked={d.listen_ipv6} onChange={(x) => set('listen_ipv6', x)}>
            同时监听 IPv6(额外监听 [::] 同端口)
          </Check>
          <Check checked={d.redirect_http_to_https} onChange={(x) => set('redirect_http_to_https', x)}>
            将 HTTP 请求跳转到 HTTPS
          </Check>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="默认证书文件">
              <Input
                value={d.default_cert_file}
                onChange={(e) => set('default_cert_file', e.target.value)}
                autoComplete="off"
                spellCheck={false}
                placeholder="例如 /certs/fullchain.pem"
              />
            </Field>
            <Field label="默认私钥文件">
              <Input
                value={d.default_key_file}
                onChange={(e) => set('default_key_file', e.target.value)}
                autoComplete="off"
                spellCheck={false}
                placeholder="例如 /certs/privkey.pem"
              />
            </Field>
          </div>
          <p className="text-xs text-muted">站点未单独配置证书时使用默认证书。</p>
          {error && (
            <p className="text-sm text-danger" role="alert">
              {error}
            </p>
          )}
          <div className="flex flex-wrap gap-2">
            <Button variant="primary" type="submit" disabled={!dirty} loading={save.isPending}>
              保存设置
            </Button>
            {dirty && (
              <Button
                onClick={() => {
                  setD(data.settings)
                  setDirty(false)
                  setError('')
                }}
              >
                撤销修改
              </Button>
            )}
          </div>
        </form>
      </Card>
      <Card className="grid content-start gap-3 p-5">
        <div className="flex items-center justify-between gap-2">
          <h2 className="font-semibold">监听状态</h2>
          <Button size="sm" onClick={() => reload.mutate()} loading={reload.isPending} disabled={save.isPending}>
            重试监听 / 重载证书
          </Button>
        </div>
        {listeners.length === 0 ? (
          <p className="text-sm text-muted">暂无监听。</p>
        ) : (
          <ul className="grid gap-2">
            {listeners.map((l, i) => (
              <li key={`${l.name}-${l.network}-${i}`} className="rounded-xl border border-border px-3 py-2">
                <div className="flex flex-wrap items-center gap-2 text-sm">
                  <Badge>{l.name.toUpperCase()}</Badge>
                  <span className="font-mono text-[13px]">
                    {l.addr}
                    {l.network && <span className="text-muted"> · {l.network}</span>}
                  </span>
                  <span className="ml-auto">
                    <StatusBadge
                      label={l.state === 'listening' ? '监听中' : l.state === 'error' ? '异常' : l.state}
                      tone={l.state === 'listening' ? 'success' : l.state === 'error' ? 'danger' : 'neutral'}
                    />
                  </span>
                </div>
                {l.state === 'error' && l.error && <p className="mt-1 break-words text-xs text-danger">{l.error}</p>}
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  )
}
