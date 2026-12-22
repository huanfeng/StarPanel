import { useQuery } from '@tanstack/react-query'
import { ArrowRight, CheckCircle2, CircleAlert, Copy, Loader2 } from 'lucide-react'
import type { ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { toast } from 'sonner'
import { Badge, Button, Card, TopBar, copyText, cn } from '@star/ui'
import { api } from '../lib/api'
import { formatClock, formatUptime } from '../lib/format'
import { formatBytes } from '../lib/rules'
import { formatPercent, type SystemSnapshot } from '../lib/system'

// ───── 接口数据(GET /api/overview)─────

interface StunItem {
  id: string
  name: string
  protocol: string
  enabled: boolean
  phase: string
  mapped?: string
  verification?: string
  error?: string
  updated_at?: string
}
interface ForwardItem {
  id: string
  name: string
  protocol: string
  enabled: boolean
  phase: string
  listen: string
  target: string
  error?: string
}
interface DDNSItem {
  id: string
  name: string
  provider: string
  domains: string[]
  phase: string
  ipv4?: string
  ipv6?: string
  last_result?: string
  error?: string
  checked_at?: string
}
interface ACMEItem {
  id: string
  domains: string[]
  challenge: string
  state: string
  not_after?: string
  error?: string
}
interface Listener {
  name: string
  addr: string
  state: string
  error?: string
}
interface Feature {
  name: string
  label: string
  enabled: boolean
}
export interface OverviewData {
  system: { listen: string; tls: string; uptime_seconds: number; version: string }
  features: Feature[]
  rules: {
    enabled: boolean
    stun?: { total: number; enabled: number; public: number; observed: number; error: number; items: StunItem[] }
    forward?: { total: number; enabled: number; listening: number; error: number; items: ForwardItem[] }
  }
  ddns: { enabled: boolean; total?: number; enabled_tasks?: number; ok?: number; error?: number; items?: DDNSItem[] }
  proxy: { enabled: boolean; listeners?: Listener[]; sites?: number; enabled_sites?: number; requests?: number; errors?: number }
  acme: { enabled: boolean; total?: number; valid?: number; error?: number; expiring_soon?: number; items?: ACMEItem[] }
}

// ───── 文案 ─────

type Tone = 'neutral' | 'accent' | 'success' | 'danger' | 'warning'
const MAX_ITEMS = 6
const EXPIRING_DAYS = 14
const DAY_MS = 86400000

const TLS_LABELS: Record<string, string> = {
  'self-signed': '自签名证书(浏览器会提示不受信任)',
  custom: '自备证书',
  proxy: '由反向代理提供 HTTPS',
  none: '明文 HTTP(仅回环地址)',
}
const PHASES: Record<string, [string, Tone]> = {
  disabled: ['已停用', 'neutral'],
  starting: ['正在启动', 'accent'],
  observed: ['已发现映射', 'warning'],
  reachable: ['公网连通', 'success'],
  error: ['异常', 'danger'],
}
const DDNS_PHASES: Record<string, [string, Tone]> = {
  ok: ['正常', 'success'],
  error: ['异常', 'danger'],
  disabled: ['已停用', 'neutral'],
  starting: ['启动中', 'accent'],
  checking: ['检测中', 'accent'],
}
const DDNS_RESULTS: Record<string, string> = { created: '已创建', updated: '已更新', unchanged: '无变化', error: '失败' }
const PROVIDERS: Record<string, string> = { cloudflare: 'Cloudflare', webhook: 'Webhook' }
const ACME_STATES: Record<string, [string, Tone]> = {
  valid: ['有效', 'success'],
  error: ['异常', 'danger'],
  expired: ['已过期', 'danger'],
  pending: ['申请中', 'accent'],
  issuing: ['申请中', 'accent'],
  renewing: ['续期中', 'accent'],
}
const FEATURE_LINKS: Record<string, string> = { rules: '/traversal', ddns: '/ddns', proxy: '/proxy', acme: '/certs', easytier: '/easytier' }

const daysUntil = (iso: string | undefined, now: number) => {
  const t = iso ? Date.parse(iso) : NaN
  return Number.isNaN(t) ? null : Math.ceil((t - now) / DAY_MS)
}
const phaseOf = (item: { phase: string; enabled: boolean }) => (PHASES[item.phase] ? item.phase : item.enabled ? 'starting' : 'disabled')

// ───── 小组件 ─────

function Proto({ value }: { value: string }) {
  return <Badge tone={value === 'udp' ? 'warning' : 'accent'}>{value.toUpperCase()}</Badge>
}

function Mono({ children }: { children: ReactNode }) {
  return <code className="min-w-0 truncate rounded-md bg-surface-2 px-1.5 py-0.5 font-mono text-xs">{children}</code>
}

function CopyButton({ value, label }: { value: string; label: string }) {
  return (
    <Button
      variant="ghost"
      size="icon"
      className="size-7"
      aria-label={`复制${label}`}
      tooltip={`复制${label}`}
      onClick={async () => {
        if (await copyText(value)) toast.success(`已复制${label}:${value}`)
        else toast.error('无法写入剪贴板,请手动选中复制')
      }}
    >
      <Copy className="size-3.5" />
    </Button>
  )
}

function Item({ name, tags, badge, children }: { name: string; tags?: ReactNode; badge: [string, Tone]; children?: ReactNode }) {
  return (
    <li className="grid gap-1.5 border-t border-border py-2.5 first:border-t-0 first:pt-0">
      <div className="flex min-w-0 items-center gap-2">
        <strong className="min-w-0 truncate text-sm font-medium">{name || '(未命名)'}</strong>
        {tags}
        <Badge tone={badge[1]} className="ml-auto shrink-0">
          {badge[0]}
        </Badge>
      </div>
      {children}
    </li>
  )
}

function Detail({ children }: { children: ReactNode }) {
  return <div className="flex min-w-0 flex-wrap items-center gap-1.5 text-xs text-muted">{children}</div>
}

function ItemError({ text }: { text?: string }) {
  return text ? <p className="text-xs text-danger [overflow-wrap:anywhere]">{text}</p> : null
}

function Guide({ text, to, action }: { text: string; to: string; action: string }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl bg-surface-2 px-3 py-3 text-sm">
      <span className="text-muted">{text}</span>
      <Link to={to} className="inline-flex items-center gap-1 font-medium text-accent hover:underline">
        {action} <ArrowRight className="size-3.5" />
      </Link>
    </div>
  )
}

function ItemList<T>({ items, to, render }: { items: T[]; to: string; render: (item: T) => ReactNode }) {
  return (
    <>
      <ul>{items.slice(0, MAX_ITEMS).map(render)}</ul>
      {items.length > MAX_ITEMS && (
        <Link to={to} className="mt-1 inline-block text-xs font-medium text-accent hover:underline">
          还有 {items.length - MAX_ITEMS} 项,查看全部
        </Link>
      )}
    </>
  )
}

function FeatureCard({
  title,
  to,
  enabled,
  sub,
  alert,
  children,
}: {
  title: string
  to: string
  enabled: boolean
  sub: string
  alert?: string
  children: ReactNode
}) {
  return (
    <Card className={cn('flex min-w-0 flex-col gap-3 p-4', alert && 'border-danger/40')}>
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <Link to={to} className="font-semibold hover:text-accent">
            {title}
          </Link>
          <p className="mt-0.5 text-xs text-muted">{enabled ? sub : '已关闭'}</p>
        </div>
        {enabled && alert && <Badge tone="danger">{alert}</Badge>}
      </div>
      {enabled ? children : <Guide text="此功能当前已关闭,已有配置会保留。" to="/settings" action="前往开启" />}
    </Card>
  )
}

// ───── 各卡片 ─────

function StunCard({ data }: { data: OverviewData['rules'] }) {
  const b = { total: 0, enabled: 0, public: 0, observed: 0, error: 0, items: [], ...data.stun }
  return (
    <FeatureCard
      title="STUN 穿透"
      to="/traversal"
      enabled={data.enabled}
      sub={`共 ${b.total} 条 · 已启用 ${b.enabled} · 公网连通 ${b.public} · 已发现映射 ${b.observed}`}
      alert={b.error ? `${b.error} 项异常` : undefined}
    >
      {b.items.length === 0 ? (
        <Guide text="还没有 STUN 穿透规则。" to="/traversal" action="添加穿透规则" />
      ) : (
        <ItemList
          items={b.items}
          to="/traversal"
          render={(i) => {
            const extra = [i.verification, formatClock(i.updated_at) && `更新于 ${formatClock(i.updated_at)}`].filter(Boolean).join(' · ')
            return (
              <Item key={i.id} name={i.name} tags={<Proto value={i.protocol} />} badge={PHASES[phaseOf(i)]!}>
                <Detail>
                  {i.mapped ? (
                    <>
                      <Mono>{i.mapped}</Mono>
                      <CopyButton value={i.mapped} label="公网地址" />
                    </>
                  ) : (
                    <span>{i.enabled ? '暂无公网映射' : '规则已停用'}</span>
                  )}
                </Detail>
                {extra && <Detail>{extra}</Detail>}
                <ItemError text={i.error} />
              </Item>
            )
          }}
        />
      )}
    </FeatureCard>
  )
}

function ForwardCard({ data }: { data: OverviewData['rules'] }) {
  const b = { total: 0, enabled: 0, listening: 0, error: 0, items: [], ...data.forward }
  return (
    <FeatureCard
      title="端口转发"
      to="/forward"
      enabled={data.enabled}
      sub={`共 ${b.total} 条 · 已启用 ${b.enabled} · 监听正常 ${b.listening}`}
      alert={b.error ? `${b.error} 项异常` : undefined}
    >
      {b.items.length === 0 ? (
        <Guide text="还没有端口转发规则。" to="/forward" action="添加转发规则" />
      ) : (
        <ItemList
          items={b.items}
          to="/forward"
          render={(i) => {
            const phase = phaseOf(i)
            const badge: [string, Tone] = phase === 'reachable' ? ['监听正常', 'success'] : PHASES[phase]!
            return (
              <Item key={i.id} name={i.name} tags={<Proto value={i.protocol} />} badge={badge}>
                <Detail>
                  <Mono>{i.listen || '—'}</Mono>
                  <ArrowRight className="size-3 shrink-0" />
                  <Mono>{i.target || '—'}</Mono>
                </Detail>
                <ItemError text={i.error} />
              </Item>
            )
          }}
        />
      )}
    </FeatureCard>
  )
}

function DDNSCard({ data }: { data: OverviewData['ddns'] }) {
  const b = { total: 0, enabled_tasks: 0, ok: 0, error: 0, items: [] as DDNSItem[], ...data }
  return (
    <FeatureCard
      title="动态域名"
      to="/ddns"
      enabled={data.enabled}
      sub={`共 ${b.total} 个任务 · 已启用 ${b.enabled_tasks} · 正常 ${b.ok}`}
      alert={b.error ? `${b.error} 项异常` : undefined}
    >
      {b.items.length === 0 ? (
        <Guide text="还没有 DDNS 任务。" to="/ddns" action="添加 DDNS 任务" />
      ) : (
        <ItemList
          items={b.items}
          to="/ddns"
          render={(i) => {
            const result = DDNS_RESULTS[i.last_result ?? ''] ?? i.last_result
            const when = formatClock(i.checked_at)
            return (
              <Item
                key={i.id}
                name={i.name}
                tags={<span className="text-xs text-muted">{PROVIDERS[i.provider] ?? i.provider}</span>}
                badge={DDNS_PHASES[i.phase] ?? [i.phase || '未知', 'neutral']}
              >
                {i.domains.length > 0 && <Detail>{i.domains.join('、')}</Detail>}
                {(i.ipv4 || i.ipv6) && (
                  <Detail>
                    {i.ipv4 && (
                      <>
                        IPv4 <Mono>{i.ipv4}</Mono>
                      </>
                    )}
                    {i.ipv6 && (
                      <>
                        IPv6 <Mono>{i.ipv6}</Mono>
                      </>
                    )}
                  </Detail>
                )}
                {(result || when) && <Detail>{[result, when && `检测于 ${when}`].filter(Boolean).join(' · ')}</Detail>}
                <ItemError text={i.error} />
              </Item>
            )
          }}
        />
      )}
    </FeatureCard>
  )
}

function ProxyCard({ data }: { data: OverviewData['proxy'] }) {
  const b = { sites: 0, enabled_sites: 0, requests: 0, errors: 0, listeners: [] as Listener[], ...data }
  const bad = b.listeners.filter((l) => l.state === 'error').length
  return (
    <FeatureCard
      title="反向代理"
      to="/proxy"
      enabled={data.enabled}
      sub={`站点 ${b.sites} 个 · 已启用 ${b.enabled_sites} · 请求 ${b.requests} 次 · 错误 ${b.errors} 次`}
      alert={bad ? `${bad} 个监听异常` : undefined}
    >
      {b.listeners.length === 0 ? (
        <Guide text={b.sites ? '没有正在监听的端口。' : '还没有反代站点。'} to="/proxy" action={b.sites ? '查看反向代理' : '添加反代站点'} />
      ) : (
        <ItemList
          items={b.listeners}
          to="/proxy"
          render={(l) => (
            <Item
              key={l.name + l.addr}
              name={l.name}
              badge={l.state === 'listening' ? ['监听中', 'success'] : [l.state === 'error' ? '异常' : l.state || '未知', 'danger']}
            >
              <Detail>
                <Mono>{l.addr || '—'}</Mono>
              </Detail>
              <ItemError text={l.error} />
            </Item>
          )}
        />
      )}
    </FeatureCard>
  )
}

function ACMECard({ data, now }: { data: OverviewData['acme']; now: number }) {
  const b = { total: 0, valid: 0, error: 0, expiring_soon: 0, items: [] as ACMEItem[], ...data }
  const items = b.items.map((i) => ({ ...i, days: daysUntil(i.not_after, now) }))
  const soon = items.filter((i) => i.days !== null && i.days <= EXPIRING_DAYS && i.state !== 'error').length
  const failed = items.filter((i) => i.state === 'error' || i.error).length
  const count = Math.max(b.error + b.expiring_soon, failed + soon)
  return (
    <FeatureCard
      title="证书"
      to="/certs"
      enabled={data.enabled}
      sub={`共 ${b.total} 张 · 有效 ${b.valid}${b.expiring_soon ? ` · ${b.expiring_soon} 张即将到期` : ''}`}
      alert={count ? `${count} 项需处理` : undefined}
    >
      {items.length === 0 ? (
        <Guide text="还没有自动申请的证书。" to="/certs" action="前往申请证书" />
      ) : (
        <ItemList
          items={items}
          to="/certs"
          render={(i) => (
            <Item
              key={i.id}
              name={i.domains.join('、')}
              tags={<span className="text-xs text-muted">{i.challenge}</span>}
              badge={ACME_STATES[i.state] ?? [i.state || '未知', 'neutral']}
            >
              {i.days !== null && (
                <Detail>
                  <strong className={cn('font-medium', i.days <= EXPIRING_DAYS ? 'text-warning' : 'text-text')}>
                    {i.days < 0 ? `已过期 ${-i.days} 天` : i.days === 0 ? '今天到期' : `还剩 ${i.days} 天`}
                  </strong>
                  <span>到期 {new Date(i.not_after!).toLocaleDateString('zh-CN')}</span>
                </Detail>
              )}
              <ItemError text={i.error} />
            </Item>
          )}
        />
      )}
    </FeatureCard>
  )
}

// ───── 需要关注 ─────

export function attentionEntries(data: OverviewData, now: number): { text: string; to: string }[] {
  const found: { text: string; to: string }[] = []
  const add = (text: string, to: string) => found.push({ text, to })
  const { rules, ddns, proxy, acme } = data
  if (rules.enabled) {
    const stunBad = (rules.stun?.items ?? []).filter((i) => i.phase === 'error')
    const fwdBad = (rules.forward?.items ?? []).filter((i) => i.phase === 'error')
    stunBad.forEach((i) => add(`STUN 穿透「${i.name}」异常`, '/traversal'))
    fwdBad.forEach((i) => add(`端口转发「${i.name}」异常`, '/forward'))
    if (!stunBad.length && rules.stun?.error) add(`${rules.stun.error} 条 STUN 穿透规则异常`, '/traversal')
    if (!fwdBad.length && rules.forward?.error) add(`${rules.forward.error} 条端口转发规则异常`, '/forward')
  }
  if (ddns.enabled) {
    const bad = (ddns.items ?? []).filter((i) => i.phase === 'error')
    bad.forEach((i) => add(`DDNS「${i.name}」更新失败${i.error ? ':' + i.error : ''}`, '/ddns'))
    if (!bad.length && ddns.error) add(`${ddns.error} 个 DDNS 任务异常`, '/ddns')
  }
  if (proxy.enabled) {
    for (const l of proxy.listeners ?? []) if (l.state === 'error') add(`反向代理监听 ${l.name || l.addr} 异常${l.error ? ':' + l.error : ''}`, '/proxy')
  }
  if (acme.enabled) {
    let flagged = 0
    for (const i of acme.items ?? []) {
      const domains = i.domains.join('、')
      const days = daysUntil(i.not_after, now)
      if (i.state === 'error' || i.error) {
        add(`证书 ${domains} 异常${i.error ? ':' + i.error : ''}`, '/certs')
        flagged++
      } else if (days !== null && days <= EXPIRING_DAYS) {
        add(`证书 ${domains} ${days < 0 ? '已过期' : days === 0 ? '今天到期' : `将在 ${days} 天后到期`}`, '/certs')
        flagged++
      }
    }
    const pending = (acme.error ?? 0) + (acme.expiring_soon ?? 0)
    if (!flagged && pending) add(`${pending} 张证书需要处理`, '/certs')
  }
  return found
}

function Attention({ data, now }: { data: OverviewData; now: number }) {
  const entries = attentionEntries(data, now)
  return (
    <Card className={cn('flex gap-3 p-4', entries.length ? 'border-warning/40 bg-warning-soft' : '')}>
      {entries.length ? <CircleAlert className="mt-0.5 size-5 shrink-0 text-warning" /> : <CheckCircle2 className="mt-0.5 size-5 shrink-0 text-success" />}
      <div className="min-w-0">
        <h2 className="font-semibold">{entries.length ? `需要关注(${entries.length} 项)` : '一切正常'}</h2>
        {entries.length > 0 && (
          <ul className="mt-1.5 grid gap-1 text-sm">
            {entries.map((e, i) => (
              <li key={i}>
                <Link to={e.to} className="[overflow-wrap:anywhere] hover:text-accent hover:underline">
                  {e.text}
                </Link>
              </li>
            ))}
          </ul>
        )}
      </div>
    </Card>
  )
}

function SystemCard({ data, usage }: { data: OverviewData; usage?: SystemSnapshot }) {
  const s = data.system
  const cur = usage?.current
  const rows: [string, ReactNode][] = [
    ['管理地址', <Mono key="l">{s.listen || '—'}</Mono>],
    ['HTTPS', TLS_LABELS[s.tls] ?? (s.tls || '—')],
    ['运行时间', formatUptime(s.uptime_seconds)],
    ['版本', s.version || '—'],
    [
      '资源占用',
      cur ? (
        <Link key="u" to="/system" className="tabular-nums text-accent hover:underline">
          CPU {formatPercent(cur.cpu)} · 内存 {formatBytes(cur.rss ?? cur.go_memory)} · 连接 {cur.connections}
        </Link>
      ) : (
        '—'
      ),
    ],
  ]
  return (
    <Card className="grid gap-4 p-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
      <dl className="grid gap-2 text-sm">
        {rows.map(([k, v]) => (
          <div key={k} className="flex min-w-0 items-center justify-between gap-4">
            <dt className="shrink-0 text-muted">{k}</dt>
            <dd className="min-w-0 truncate text-right">{v}</dd>
          </div>
        ))}
      </dl>
      <ul className="grid content-start gap-2 sm:grid-cols-2" aria-label="功能状态">
        {data.features.map((f) => (
          <li key={f.name}>
            <Link
              to={FEATURE_LINKS[f.name] ?? '/'}
              className="flex items-center gap-2 rounded-xl border border-border px-3 py-2 text-sm transition-colors hover:bg-surface-hover"
            >
              <span className={cn('size-2 shrink-0 rounded-full', f.enabled ? 'bg-success' : 'bg-muted/50')} />
              <span className="min-w-0 flex-1 truncate">{f.label || f.name}</span>
              <span className="text-xs text-muted">{f.enabled ? '已开启' : '已关闭'}</span>
            </Link>
          </li>
        ))}
      </ul>
    </Card>
  )
}

export default function Overview() {
  const q = useQuery({ queryKey: ['overview'], queryFn: () => api<OverviewData>('/api/overview', { timeout: 8000 }), refetchInterval: 5000 })
  const usage = useQuery({ queryKey: ['system-brief'], queryFn: () => api<SystemSnapshot>('/api/system?brief=1', { timeout: 8000 }), refetchInterval: 5000 })
  const data = q.data
  const now = Date.now()
  return (
    <div className="mx-auto grid w-full max-w-6xl gap-4 p-4 sm:p-6">
      <TopBar
        title="概览"
        desc="各项功能的实时状态,每 5 秒自动刷新。"
        actions={q.isError && data ? <Badge tone="warning">连接中断,正在重试</Badge> : undefined}
      />
      {!data ? (
        <Card className="flex items-center gap-2 p-6 text-sm text-muted">
          {q.isError ? (
            <>
              <CircleAlert className="size-4 text-warning" /> 暂时无法读取状态,页面会自动重试
            </>
          ) : (
            <>
              <Loader2 className="size-4 animate-spin" /> 正在读取状态…
            </>
          )}
        </Card>
      ) : (
        <>
          <Attention data={data} now={now} />
          <SystemCard data={data} usage={usage.data} />
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            <StunCard data={data.rules} />
            <ForwardCard data={data.rules} />
            <DDNSCard data={data.ddns} />
            <ProxyCard data={data.proxy} />
            <ACMECard data={data.acme} now={now} />
          </div>
        </>
      )}
    </div>
  )
}
