import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus, Search } from 'lucide-react'
import { useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { toast } from 'sonner'
import { Button, Card, Dialog, Input, Select, Switch, TopBar, cn, useConfirm } from '@star/ui'
import { Copyable, DetailList, EmptyState, FeatureOff, LogView, StatusBadge, type LogEvent } from '../../components/common'
import { Tabs } from '../../components/Tabs'
import { api } from '../../lib/api'
import { formatClock } from '../../lib/format'
import {
  LOG_KINDS,
  externalHTTPS,
  IP_VERSIONS,
  listenLabel,
  phaseLabel,
  phaseOf,
  targetText,
  trafficText,
  type RuleEntry,
  type RuleMode,
  type RulesData,
  type WebhookFields,
} from '../../lib/rules'
import { RuleEditor } from './RuleEditor'
import { StunSettings } from './StunSettings'

const TEXT: Record<RuleMode, { title: string; desc: string; noun: string; empty: string }> = {
  stun: {
    title: 'STUN 穿透',
    desc: '通过 STUN 获取公网映射,查看映射地址与公网连通状态。',
    noun: '穿透规则',
    empty: '添加 STUN 穿透规则,获取公网映射并检测连通性。',
  },
  forward: {
    title: '端口转发',
    desc: '把本机监听的 TCP/UDP 端口转发到内网目标,查看监听与转发状态。',
    noun: '转发规则',
    empty: '添加端口转发规则,把本机端口转发到内网目标。',
  },
}
const FILTERS: Record<RuleMode, { value: string; label: string }[]> = {
  stun: [
    { value: 'all', label: '全部状态' },
    { value: 'enabled', label: '已启用' },
    { value: 'public', label: '公网连通' },
    { value: 'observed', label: '已发现映射' },
    { value: 'starting', label: '正在启动' },
    { value: 'error', label: '异常' },
    { value: 'disabled', label: '已停用' },
  ],
  forward: [
    { value: 'all', label: '全部状态' },
    { value: 'enabled', label: '已启用' },
    { value: 'local', label: '本地监听正常' },
    { value: 'starting', label: '正在启动' },
    { value: 'error', label: '异常' },
    { value: 'disabled', label: '已停用' },
  ],
}

function matches(entry: RuleEntry, state: string) {
  const phase = phaseOf(entry)
  switch (state) {
    case 'all':
      return true
    case 'enabled':
      return entry.rule.enabled
    case 'public':
    case 'local':
      return phase === 'reachable'
    default:
      return phase === state
  }
}

const rulePath = (id: string) => `/api/rules/${encodeURIComponent(id)}`

export default function RulesPage({ mode }: { mode: RuleMode }) {
  const t = TEXT[mode]
  const [params, setParams] = useSearchParams()
  const tab = mode === 'stun' && params.get('tab') === 'settings' ? 'settings' : 'rules'
  return (
    <div className="mx-auto grid w-full max-w-6xl gap-4 p-4 sm:p-6">
      <TopBar title={t.title} desc={t.desc} />
      {mode === 'stun' && (
        <Tabs
          id="stun"
          value={tab}
          onChange={(v) => setParams(v === 'rules' ? {} : { tab: v }, { replace: true })}
          items={[
            { value: 'rules', label: '规则列表' },
            { value: 'settings', label: 'STUN 服务器' },
          ]}
        />
      )}
      {tab === 'settings' ? <StunSettings /> : <RuleList mode={mode} />}
    </div>
  )
}

function RuleList({ mode }: { mode: RuleMode }) {
  const t = TEXT[mode]
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['rules'], queryFn: () => api<RulesData>('/api/rules'), refetchInterval: 2000 })
  const [query, setQuery] = useState('')
  const [state, setState] = useState('all')
  const [selected, setSelected] = useState<string | null>(null)
  const [editor, setEditor] = useState<{ key: number; entry: RuleEntry | null; open: boolean }>({ key: 0, entry: null, open: false })
  const busy = useBusy()

  const own = useMemo(() => (q.data?.rules ?? []).filter((e) => e.rule.mode === mode), [q.data, mode])
  const shown = useMemo(() => {
    const s = query.trim().toLowerCase()
    return own.filter(
      (e) =>
        matches(e, state) && (!s || [e.rule.name, e.rule.listen, e.rule.target, e.status?.local, e.status?.mapped].some((x) => x?.toLowerCase().includes(s))),
    )
  }, [own, query, state])
  const globalWebhook = q.data?.global_webhook ?? { webhook_url: '' }

  const setEntry = (entry: RuleEntry) =>
    qc.setQueryData<RulesData>(['rules'], (old) => {
      if (!old) return old
      const exists = old.rules.some((e) => e.rule.id === entry.rule.id)
      return { ...old, rules: exists ? old.rules.map((e) => (e.rule.id === entry.rule.id ? entry : e)) : [...old.rules, entry] }
    })

  const action = useMutation({
    mutationFn: async ({ entry, kind }: { entry: RuleEntry; kind: 'check' | 'toggle' | 'delete' }) => {
      busy.add(entry.rule.id)
      try {
        if (kind === 'check') await api(`${rulePath(entry.rule.id)}/check`, { method: 'POST' })
        else if (kind === 'toggle') setEntry(await api<RuleEntry>(rulePath(entry.rule.id), { method: 'PATCH', body: { enabled: !entry.rule.enabled } }))
        else await api(rulePath(entry.rule.id), { method: 'DELETE' })
      } finally {
        busy.remove(entry.rule.id)
      }
    },
    onSuccess: (_, { entry, kind }) => {
      if (kind === 'delete') setSelected(null)
      toast.success(kind === 'check' ? '已请求立即检测' : kind === 'delete' ? '已删除规则' : entry.rule.enabled ? '已停用规则' : '已启用规则')
      void qc.invalidateQueries({ queryKey: ['rules'] })
    },
    onError: (e: Error) => toast.error(e.message),
  })
  const run = (entry: RuleEntry, kind: 'check' | 'toggle' | 'delete') => action.mutate({ entry, kind })

  if (q.data?.disabled) return <FeatureOff name="rules" label="穿透与转发" />

  const openEditor = (entry: RuleEntry | null) => {
    setSelected(null)
    setEditor((e) => ({ key: e.key + 1, entry, open: true }))
  }
  const selectedEntry = own.find((e) => e.rule.id === selected) ?? null

  return (
    <>
      <Card className="overflow-hidden">
        <div className="flex flex-wrap items-center gap-2 border-b border-border p-3">
          <h2 className="mr-2 font-semibold">
            {t.noun}
            {q.data && <span className="ml-2 text-sm font-normal text-muted">{shown.length}</span>}
          </h2>
          <div className="relative min-w-0 flex-1 basis-48">
            <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted" />
            <Input type="search" aria-label="搜索规则" placeholder="搜索名称或地址" className="pl-9" value={query} onChange={(e) => setQuery(e.target.value)} />
          </div>
          <Select value={state} onValueChange={setState} options={FILTERS[mode]} className="w-36" />
          <Button variant="primary" onClick={() => openEditor(null)} disabled={!q.data}>
            <Plus className="size-4" />
            添加{t.noun}
          </Button>
        </div>
        {shown.length > 0 ? (
          <ul className="divide-y divide-border">
            {shown.map((e) => (
              <RuleRow
                key={e.rule.id}
                entry={e}
                mode={mode}
                busy={busy.has(e.rule.id)}
                onOpen={() => setSelected(e.rule.id)}
                onToggle={() => run(e, 'toggle')}
                onCheck={() => run(e, 'check')}
              />
            ))}
          </ul>
        ) : !q.data ? (
          <EmptyState
            title={q.isError ? '暂时无法读取规则' : '正在加载规则'}
            desc={q.isError ? '管理服务连接中断,页面会自动重试。' : undefined}
            action={q.isError ? <Button onClick={() => void q.refetch()}>立即重试</Button> : undefined}
          />
        ) : own.length === 0 ? (
          <EmptyState
            title={`还没有${t.noun}`}
            desc={t.empty}
            action={
              <Button variant="primary" onClick={() => openEditor(null)}>
                添加{t.noun}
              </Button>
            }
          />
        ) : (
          <EmptyState
            title="没有符合条件的规则"
            desc="试试其他关键词或清除当前筛选。"
            action={
              <Button
                onClick={() => {
                  setQuery('')
                  setState('all')
                }}
              >
                清除筛选
              </Button>
            }
          />
        )}
        {q.data && (
          <div className="flex flex-wrap justify-between gap-2 border-t border-border px-4 py-2 text-xs text-muted">
            <span>
              显示 {shown.length} 条 · 共 {own.length} 条
            </span>
            <span className={cn(q.isError && 'text-danger')}>
              {q.isError ? '连接中断,正在重试' : `已同步 ${new Date(q.dataUpdatedAt).toLocaleTimeString('zh-CN', { hour12: false })}`}
            </span>
          </div>
        )}
      </Card>

      <RuleDetails
        entry={selectedEntry}
        mode={mode}
        globalWebhook={globalWebhook}
        busy={selectedEntry ? busy.has(selectedEntry.rule.id) : false}
        onClose={() => setSelected(null)}
        onEdit={() => selectedEntry && openEditor(selectedEntry)}
        onAction={(kind) => selectedEntry && run(selectedEntry, kind)}
      />

      {editor.key > 0 && (
        <RuleEditor
          key={editor.key}
          open={editor.open}
          onOpenChange={(open) => setEditor((e) => ({ ...e, open }))}
          mode={mode}
          entry={editor.entry}
          interfaces={q.data?.interfaces ?? []}
          globalWebhook={globalWebhook}
          onSaved={(entry, created) => {
            setEntry(entry)
            if (created) {
              setQuery('')
              setState('all')
            }
            void qc.invalidateQueries({ queryKey: ['rules'] })
          }}
          onGlobalSaved={(g) => qc.setQueryData<RulesData>(['rules'], (old) => old && { ...old, global_webhook: g })}
        />
      )}
    </>
  )
}

/** 正在操作中的规则 id(防止重复点击) */
function useBusy() {
  const [ids, setIds] = useState<ReadonlySet<string>>(new Set())
  return {
    has: (id: string) => ids.has(id),
    add: (id: string) => setIds((s) => new Set(s).add(id)),
    remove: (id: string) =>
      setIds((s) => {
        const n = new Set(s)
        n.delete(id)
        return n
      }),
  }
}

function RuleRow({
  entry,
  mode,
  busy,
  onOpen,
  onToggle,
  onCheck,
}: {
  entry: RuleEntry
  mode: RuleMode
  busy: boolean
  onOpen: () => void
  onToggle: () => void
  onCheck: () => void
}) {
  const { rule, status } = entry
  const [label, tone] = phaseLabel(entry)
  const traffic = trafficText(entry)
  return (
    <li
      className={cn(
        'grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-2 px-4 py-3 md:grid-cols-[minmax(10rem,1.2fr)_9rem_minmax(12rem,1.6fr)_auto]',
        mode === 'stun'
          ? 'lg:grid-cols-[minmax(10rem,1.2fr)_9rem_minmax(12rem,1.6fr)_minmax(9rem,1fr)_6.5rem_auto]'
          : 'lg:grid-cols-[minmax(10rem,1.2fr)_9rem_minmax(12rem,2fr)_6.5rem_auto]',
      )}
    >
      <div className="min-w-0">
        <button type="button" onClick={onOpen} className="max-w-full truncate text-left font-medium hover:text-accent">
          {rule.name}
        </button>
        <div className="mt-0.5 flex items-center gap-1.5 text-xs text-muted">
          <span className={cn('rounded px-1 font-mono', rule.protocol === 'udp' ? 'bg-accent-soft text-accent' : 'bg-surface-2')}>
            {rule.protocol.toUpperCase()}
          </span>
          {rule.ip_version && <span className="rounded bg-success-soft px-1 font-mono text-success">{rule.ip_version === 'dual' ? 'v4+v6' : 'IPv6'}</span>}
          {rule.mode === 'forward' ? '端口转发' : 'STUN 穿透'}
        </div>
      </div>
      <div className="flex items-center gap-2 justify-self-end md:justify-self-start">
        <Switch checked={rule.enabled} disabled={busy} onCheckedChange={onToggle} aria-label={`启用「${rule.name}」`} />
        <StatusBadge label={label} tone={tone} />
      </div>
      <div className="col-span-2 min-w-0 text-sm md:col-span-1">
        <div className="truncate font-mono text-[13px]">{listenLabel(status?.local || rule.listen, rule.ip_version)}</div>
        <div className="truncate font-mono text-xs text-muted">→ {targetText(rule)}</div>
        {traffic && <div className="truncate text-xs text-muted">{traffic}</div>}
      </div>
      {mode === 'stun' && (
        <div className="min-w-0 max-lg:hidden">
          <div className="truncate font-mono text-[13px]">{status?.mapped || '—'}</div>
          <div className="text-xs text-muted">公网映射</div>
        </div>
      )}
      <div className="text-xs tabular-nums text-muted max-lg:hidden">{formatClock(status?.checked_at) || '—'}</div>
      <div className="col-span-2 flex gap-1 md:col-span-1 md:justify-end">
        {mode === 'stun' && status?.mapped && <span className="mr-auto self-center truncate font-mono text-[13px] lg:hidden">{status.mapped}</span>}
        <Button size="sm" variant="ghost" onClick={onCheck} disabled={!rule.enabled || busy} aria-label={`立即检测「${rule.name}」`}>
          检测
        </Button>
        <Button size="sm" variant="secondary" onClick={onOpen} aria-label={`查看「${rule.name}」详情`}>
          详情
        </Button>
      </div>
    </li>
  )
}

function RuleDetails({
  entry,
  mode,
  globalWebhook,
  busy,
  onClose,
  onEdit,
  onAction,
}: {
  entry: RuleEntry | null
  mode: RuleMode
  globalWebhook: WebhookFields
  busy: boolean
  onClose: () => void
  onEdit: () => void
  onAction: (kind: 'check' | 'toggle' | 'delete') => void
}) {
  const [pane, setPane] = useState<'overview' | 'logs'>('overview')
  const [last, setLast] = useState<RuleEntry | null>(entry)
  const { confirm: ask, confirmNode } = useConfirm()
  if (entry && entry !== last) setLast(entry)
  const shown = entry ?? last // 关闭动画期间沿用最后的内容
  const id = entry?.rule.id
  const logs = useQuery({
    queryKey: ['rule-logs', id],
    queryFn: () => api<{ events: LogEvent[] }>(`${rulePath(id!)}/logs`),
    enabled: !!id && pane === 'logs',
    refetchInterval: 2000,
  })
  if (!shown) return null
  const { rule, status } = shown
  const [label, tone] = phaseLabel(shown)
  const local = listenLabel(status?.local || rule.listen, rule.ip_version)
  const https = externalHTTPS(status?.https_url)
  const webhookTrigger = rule.webhook_global ? globalWebhook.webhook_trigger : rule.webhook_trigger
  const webhookWaiting = (rule.webhook_url || rule.webhook_global) && (webhookTrigger === 'mapped' ? '等待 STUN 公网映射' : '等待公网验证')

  return (
    <Dialog
      open={!!entry}
      onOpenChange={(o) => {
        if (!o) {
          onClose()
          setPane('overview')
        }
      }}
      title={rule.name}
      description={`${rule.mode === 'forward' ? '端口转发' : 'STUN 穿透'} · ${IP_VERSIONS[rule.ip_version ?? '']} ${rule.protocol.toUpperCase()}`}
      className="max-w-2xl"
      footer={
        <>
          <Button
            variant="danger"
            className="mr-auto"
            disabled={busy}
            onClick={async () => {
              if (await ask({ title: '删除规则', body: `将停止并删除「${rule.name}」,此操作无法撤销。`, confirmLabel: '删除规则', danger: true }))
                onAction('delete')
            }}
          >
            删除
          </Button>
          <Button disabled={busy} onClick={() => onAction('toggle')}>
            {rule.enabled ? '停用' : '启用'}
          </Button>
          <Button disabled={busy || !rule.enabled} onClick={() => onAction('check')} className="max-sm:hidden">
            立即检测
          </Button>
          <Button variant="primary" disabled={busy} onClick={onEdit}>
            编辑
          </Button>
        </>
      }
    >
      <div className="grid gap-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Tabs
            id="rule-detail"
            value={pane}
            onChange={setPane}
            items={[
              { value: 'overview', label: '运行概览' },
              { value: 'logs', label: '运行日志' },
            ]}
          />
          <StatusBadge label={label} tone={tone} />
        </div>
        {pane === 'overview' ? (
          <div className="grid gap-5">
            <section className="grid gap-2">
              <h3 className="text-sm font-semibold">连接地址</h3>
              <DetailList
                items={[
                  ['规则 ID', <Copyable label="规则 ID" value={rule.id} />],
                  ['本地监听', <Copyable label="本地监听地址" value={local} />],
                  ['转发目标', rule.bind_only ? '由路由器转发' : <Copyable label="转发目标" value={rule.target} />],
                  ['公网映射', rule.mode === 'stun' ? <Copyable label="公网映射" value={status?.mapped} /> : undefined],
                  [
                    '公开入口',
                    https ? (
                      <a href={https.href} target="_blank" rel="noopener noreferrer" className="break-all font-mono text-[13px] text-accent hover:underline">
                        {https.href}
                      </a>
                    ) : undefined,
                  ],
                ]}
              />
            </section>
            <section className="grid gap-2">
              <h3 className="text-sm font-semibold">运行详情</h3>
              <DetailList
                items={[
                  ['验证', mode === 'stun' ? status?.verification || '—' : undefined],
                  ['网卡', status?.network || rule.interface],
                  ['探测服务器', status?.observer],
                  ['保活', status?.keepalive],
                  ['NAT-PMP 网关', status?.gateway || rule.natpmp_gateway],
                  ['UPnP', status?.upnp || (rule.upnp ? '等待映射' : '')],
                  ['Webhook', status?.webhook || webhookWaiting],
                  ['流量', trafficText(shown)],
                  ['错误', status?.error],
                  ['最近检测', formatClock(status?.checked_at) || '—'],
                  ['状态更新', formatClock(status?.updated_at)],
                ]}
              />
            </section>
          </div>
        ) : (
          <LogView
            events={logs.data?.events}
            kinds={LOG_KINDS[mode]}
            loading={logs.isLoading}
            error={logs.error?.message}
            onReload={() => void logs.refetch()}
            reloading={logs.isFetching}
          />
        )}
      </div>
      {confirmNode}
    </Dialog>
  )
}
