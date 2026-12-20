import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ChevronDown, Plus } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { useSearchParams } from 'react-router-dom'
import { toast } from 'sonner'
import { Badge, Button, Card, DISCARD_CONFIRM, Dialog, Field, Input, Select, Switch, Tooltip, TopBar, TruncateText, cn, useConfirm } from '@star/ui'
import { CopyIcon, DetailList, EmptyState, FeatureOff, HintLines, LogView, StatusBadge, type LogEvent } from '../../components/common'
import { Tabs } from '../../components/Tabs'
import { api } from '../../lib/api'
import { formatClock, formatDateTime } from '../../lib/format'
import { PHASES, PROVIDERS, RECORD_RESULTS, VERSIONS, phaseOf, sourceText, type Account, type DDNSData, type TaskView, type Tone } from '../../lib/ddns'
import { TaskEditor } from './TaskEditor'

const taskPath = (id: string) => `/api/ddns/${encodeURIComponent(id)}`
const accountPath = (id: string) => `/api/ddns/accounts/${encodeURIComponent(id)}`

export default function DdnsPage() {
  const [params, setParams] = useSearchParams()
  const tab = params.get('tab') === 'accounts' ? 'accounts' : 'tasks'
  const q = useQuery({ queryKey: ['ddns'], queryFn: () => api<DDNSData>('/api/ddns'), refetchInterval: 3000 })
  return (
    <div className="mx-auto grid w-full max-w-6xl gap-4 p-4 sm:p-6">
      <TopBar title="动态域名" desc="定时检查公网 IP,并把它同步到域名解析(Cloudflare 或自定义 Webhook)。" />
      {q.data?.disabled ? (
        <FeatureOff name="ddns" label="动态域名" />
      ) : (
        <>
          <Tabs
            id="ddns"
            value={tab}
            onChange={(v) => setParams(v === 'tasks' ? {} : { tab: v }, { replace: true })}
            items={[
              { value: 'tasks', label: '任务列表' },
              { value: 'accounts', label: 'DNS 账号' },
            ]}
          />
          {tab === 'tasks' ? <Tasks q={q} /> : <Accounts data={q.data} />}
        </>
      )}
    </div>
  )
}

type DDNSQuery = ReturnType<typeof useQuery<DDNSData>>

function Tasks({ q }: { q: DDNSQuery }) {
  const qc = useQueryClient()
  const [busy, setBusy] = useState<ReadonlySet<string>>(new Set())
  const [editor, setEditor] = useState<{ key: number; view: TaskView | null; open: boolean }>({ key: 0, view: null, open: false })
  const [logsFor, setLogsFor] = useState<TaskView | null>(null)
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(new Set())
  const flip = (id: string) =>
    setExpanded((s) => {
      const n = new Set(s)
      if (!n.delete(id)) n.add(id)
      return n
    })
  const { confirm: ask, confirmNode } = useConfirm()
  const data = q.data
  const tasks = data?.tasks ?? []

  const setView = (view: TaskView) =>
    qc.setQueryData<DDNSData>(['ddns'], (old) => {
      if (!old) return old
      const exists = old.tasks.some((t) => t.task.id === view.task.id)
      return { ...old, tasks: exists ? old.tasks.map((t) => (t.task.id === view.task.id ? view : t)) : [...old.tasks, view] }
    })

  const action = useMutation({
    mutationFn: async ({ view, kind }: { view: TaskView; kind: 'run' | 'toggle' | 'delete' }) => {
      const id = view.task.id
      setBusy((s) => new Set(s).add(id))
      try {
        if (kind === 'run') {
          const v = await api<TaskView>(`${taskPath(id)}/run`, { method: 'POST' })
          if (v?.task) setView(v)
        } else if (kind === 'toggle') setView(await api<TaskView>(taskPath(id), { method: 'PATCH', body: { enabled: !view.task.enabled } }))
        else await api(taskPath(id), { method: 'DELETE' })
      } finally {
        setBusy((s) => {
          const n = new Set(s)
          n.delete(id)
          return n
        })
      }
    },
    onSuccess: (_, { view, kind }) => {
      toast.success(kind === 'run' ? '已请求立即更新' : kind === 'delete' ? '已删除任务' : view.task.enabled ? '已停用任务' : '已启用任务')
      void qc.invalidateQueries({ queryKey: ['ddns'] })
    },
    onError: (e: Error) => toast.error(e.message),
  })
  const openEditor = (view: TaskView | null) => setEditor((e) => ({ key: e.key + 1, view, open: true }))
  async function remove(view: TaskView) {
    const ok = await ask({
      title: '删除任务',
      body: `将停止并删除「${view.task.name}」,已写入 DNS 的记录不会被移除,此操作无法撤销。`,
      confirmLabel: '删除任务',
      danger: true,
    })
    if (ok) action.mutate({ view, kind: 'delete' })
  }

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm text-muted">{data ? `共 ${tasks.length} 个任务` : ''}</p>
        <Button variant="primary" onClick={() => openEditor(null)} disabled={!data}>
          <Plus className="size-4" />
          添加任务
        </Button>
      </div>
      {tasks.length > 0 ? (
        <Card className="overflow-hidden">
          <ul className="divide-y divide-border">
            {tasks.map((v) => (
              <TaskRow
                key={v.task.id}
                view={v}
                data={data!}
                expanded={expanded.has(v.task.id)}
                onExpand={() => flip(v.task.id)}
                busy={busy.has(v.task.id)}
                onToggle={() => action.mutate({ view: v, kind: 'toggle' })}
                onRun={() => action.mutate({ view: v, kind: 'run' })}
                onLogs={() => setLogsFor(v)}
                onEdit={() => openEditor(v)}
                onDelete={() => void remove(v)}
              />
            ))}
          </ul>
        </Card>
      ) : (
        <Card>
          {!data ? (
            <EmptyState
              title={q.isError ? '暂时无法读取任务' : '正在加载任务'}
              desc={q.isError ? '管理服务连接中断,页面会自动重试。' : undefined}
              action={q.isError ? <Button onClick={() => void q.refetch()}>立即重试</Button> : undefined}
            />
          ) : (
            <EmptyState
              title="还没有 DDNS 任务"
              desc="添加任务后,面板会定时检查公网 IP 并更新域名解析。"
              action={
                <Button variant="primary" onClick={() => openEditor(null)}>
                  添加任务
                </Button>
              }
            />
          )}
        </Card>
      )}
      {data && (
        <p className={cn('text-right text-xs text-muted', q.isError && 'text-danger')}>
          {q.isError ? '连接中断,正在重试' : `已同步 ${new Date(q.dataUpdatedAt).toLocaleTimeString('zh-CN', { hour12: false })}`}
        </p>
      )}
      {editor.key > 0 && data && (
        <TaskEditor
          key={editor.key}
          open={editor.open}
          onOpenChange={(open) => setEditor((e) => ({ ...e, open }))}
          view={editor.view}
          data={data}
          onSaved={(v) => {
            setView(v)
            void qc.invalidateQueries({ queryKey: ['ddns'] })
          }}
        />
      )}
      <TaskLogs view={logsFor} onClose={() => setLogsFor(null)} />
      {confirmNode}
    </>
  )
}

/** 记录类型对应的当前 IP:A ↔ IPv4,AAAA ↔ IPv6。 */
function currentIP(view: TaskView, type: string) {
  return type === 'AAAA' ? view.status?.ipv6 : type === 'A' ? view.status?.ipv4 : undefined
}

/** DNS 记录的汇总:有失败 → 失败;记录值和当前 IP 不一致 → 未同步;否则已同步。 */
function recordSummary(view: TaskView): [string, Tone] {
  const records = view.status?.records ?? []
  if (!view.task.enabled) return ['—', 'neutral']
  if (records.length === 0) return ['暂无记录', 'neutral']
  const failed = records.filter((r) => r.result === 'error').length
  if (failed) return [`${failed} 条失败`, 'danger']
  const stale = records.filter((r) => {
    const ip = currentIP(view, r.type)
    return ip && r.ip && r.ip !== ip
  }).length
  if (stale) return [`${stale} 条未同步`, 'warning']
  return [`已同步 ${records.length} 条`, 'success']
}

/** 记录错误里开头的「域名 类型 」与所在行重复,去掉。 */
function recordError(r: { domain: string; type: string; error?: string }) {
  const prefix = `${r.domain} ${r.type} `
  return r.error?.startsWith(prefix) ? r.error.slice(prefix.length) : r.error
}

function RecordLines({ view }: { view: TaskView }) {
  const records = view.status?.records ?? []
  if (!records.length) return <div className="opacity-60">还没有记录结果</div>
  return (
    <ul className="grid gap-0.5">
      {records.map((r, i) => {
        const [rl] = RECORD_RESULTS[r.result] ?? [r.result]
        return (
          <li key={i} className="break-all">
            <span className="opacity-60">{r.type}</span> {r.domain} → {r.ip || '—'} <span className="opacity-60">· {rl}</span>
            {r.error && <div className="opacity-80">{recordError(r)}</div>}
          </li>
        )
      })}
    </ul>
  )
}

function TaskRow({
  view,
  data,
  expanded,
  onExpand,
  busy,
  onToggle,
  onRun,
  onLogs,
  onEdit,
  onDelete,
}: {
  view: TaskView
  data: DDNSData
  expanded: boolean
  onExpand: () => void
  busy: boolean
  onToggle: () => void
  onRun: () => void
  onLogs: () => void
  onEdit: () => void
  onDelete: () => void
}) {
  const { task, status } = view
  const [label, tone] = PHASES[phaseOf(view)]!
  const account = task.account ? data.accounts.find((a) => a.id === task.account) : null
  const provider = PROVIDERS[task.provider] ?? task.provider
  const records = status?.records ?? []
  const domains = task.domains ?? []
  const [sumLabel, sumTone] = recordSummary(view)
  const source = sourceText(task, data.rules)
  const lastResult = status?.last_result ? (RECORD_RESULTS[status.last_result]?.[0] ?? status.last_result) : ''
  const ips = (
    [
      ['IPv4', task.ip_version !== 'ipv6' ? status?.ipv4 : undefined],
      ['IPv6', task.ip_version !== 'ipv4' ? status?.ipv6 : undefined],
    ] as const
  ).filter(([k]) => (k === 'IPv4' ? task.ip_version !== 'ipv6' : task.ip_version !== 'ipv4'))
  const statusHint = (
    <HintLines
      title={label}
      lines={(
        [
          ['错误', status?.error],
          ['最近结果', lastResult],
          ['最近检查', formatDateTime(status?.checked_at)],
          ['状态更新', formatDateTime(status?.updated_at)],
        ] as [string, string | undefined][]
      ).filter((l): l is [string, string] => !!l[1])}
    />
  )
  return (
    <li>
      <div className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-2 px-4 py-3 lg:grid-cols-[minmax(9rem,1.1fr)_8rem_minmax(10rem,1.3fr)_minmax(10rem,1.2fr)_7.5rem_5.5rem_auto]">
        <div className="min-w-0">
          <button type="button" onClick={onExpand} className="max-w-full text-left font-medium hover:text-accent" aria-expanded={expanded}>
            <TruncateText as="span" className="block truncate">
              {task.name}
            </TruncateText>
          </button>
          <Tooltip
            content={
              <HintLines
                title="IP 来源与更新方式"
                lines={(
                  [
                    ['IP 来源', source],
                    ['IP 版本', VERSIONS[task.ip_version] ?? task.ip_version],
                    ['检查间隔', `${task.interval_seconds} 秒`],
                    ['更新方式', provider],
                    ['账号', account?.name],
                  ] as [string, string | undefined][]
                ).filter((l): l is [string, string] => !!l[1])}
              />
            }
          >
            <p className="truncate text-xs text-muted">
              {provider + (account && account.name !== provider ? ` · ${account.name}` : '')} · {VERSIONS[task.ip_version] ?? task.ip_version}
            </p>
          </Tooltip>
        </div>
        <div className="flex items-center gap-2 justify-self-end lg:justify-self-start">
          <Switch checked={task.enabled} disabled={busy} onCheckedChange={onToggle} aria-label={`启用「${task.name}」`} />
          <Tooltip content={statusHint}>
            <span className="inline-flex">
              <StatusBadge label={label} tone={tone} />
            </span>
          </Tooltip>
        </div>
        <div className="col-span-2 flex min-w-0 items-center gap-1 lg:col-span-1">
          <Tooltip
            content={
              domains.length > 1 ? (
                <HintLines title={`${domains.length} 个域名`} lines={[]}>
                  {domains.join('\n')}
                </HintLines>
              ) : undefined
            }
          >
            <span className="truncate font-mono text-[13px]">{domains[0] ?? '—'}</span>
          </Tooltip>
          {domains.length > 1 && <span className="shrink-0 rounded bg-surface-2 px-1 text-xs text-muted">+{domains.length - 1}</span>}
          <CopyIcon label="域名" value={domains[0]} />
        </div>
        <div className="col-span-2 grid min-w-0 gap-0.5 lg:col-span-1">
          {ips.map(([k, ip]) => (
            <div key={k} className="flex min-w-0 items-center gap-1">
              <span className="w-8 shrink-0 text-xs text-muted">{k}</span>
              <Tooltip
                content={
                  <HintLines
                    title={`当前 ${k}`}
                    lines={[
                      ['地址', ip || '尚未检测到'],
                      ['来源', source],
                    ]}
                  />
                }
              >
                <span className="truncate font-mono text-[13px]">{ip || '—'}</span>
              </Tooltip>
              <CopyIcon label={k + ' 地址'} value={ip} />
            </div>
          ))}
        </div>
        <Tooltip content={<HintLines title="DNS 记录">{<RecordLines view={view} />}</HintLines>}>
          <span className="inline-flex justify-self-start">
            <Badge tone={sumTone}>{sumLabel}</Badge>
          </span>
        </Tooltip>
        <Tooltip
          content={
            status?.checked_at ? (
              <HintLines
                lines={[
                  ['最近检查', formatDateTime(status.checked_at)],
                  ['检查间隔', `${task.interval_seconds} 秒`],
                ]}
              />
            ) : undefined
          }
        >
          <span className="justify-self-end text-xs tabular-nums text-muted lg:justify-self-start">{formatClock(status?.checked_at) || '—'}</span>
        </Tooltip>
        <div className="col-span-2 flex items-center justify-end gap-1 lg:col-span-1">
          <Button
            size="sm"
            variant="ghost"
            onClick={onRun}
            disabled={!task.enabled || busy}
            aria-label={`立即更新「${task.name}」`}
            tooltip="立即检查 IP 并更新记录"
          >
            立即更新
          </Button>
          <Button
            size="icon"
            variant="ghost"
            className="size-8"
            onClick={onExpand}
            aria-expanded={expanded}
            aria-label={expanded ? '收起详情' : '展开详情'}
            tooltip={expanded ? '收起' : '展开详情'}
          >
            <ChevronDown className={cn('size-4 transition-transform', expanded && 'rotate-180')} />
          </Button>
        </div>
      </div>
      {expanded && (
        <div className="grid gap-4 border-t border-dashed border-border bg-surface-2/40 px-4 py-3 md:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)]">
          <DetailList
            items={[
              ['IP 来源', `${source} · 每 ${task.interval_seconds} 秒`],
              ['更新方式', provider + (account ? ` · ${account.name}` : '')],
              [
                '域名',
                <span className="grid gap-0.5 font-mono text-[13px]">
                  {domains.map((d) => (
                    <span key={d}>{d}</span>
                  ))}
                </span>,
              ],
              ['最近结果', lastResult],
              // 记录各自的错误在右侧列出,这里只显示与记录无关的错误(如取不到 IP)
              ['错误', records.some((r) => r.error) ? undefined : status?.error],
              ['状态更新', formatDateTime(status?.updated_at)],
            ]}
          />
          <div className="grid content-start gap-2">
            <h4 className="text-xs font-medium text-muted">DNS 记录({records.length})</h4>
            {records.length ? (
              <ul className="grid gap-1.5">
                {records.map((r, i) => {
                  const [rl, rt] = RECORD_RESULTS[r.result] ?? [r.result, 'neutral' as const]
                  const stale = r.result !== 'error' && r.ip && currentIP(view, r.type) && r.ip !== currentIP(view, r.type)
                  return (
                    <li key={`${r.domain}-${r.type}-${i}`} className="grid gap-0.5 text-sm">
                      <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                        <Badge tone={stale ? 'warning' : rt}>{stale ? '未同步' : rl}</Badge>
                        <span className="text-xs text-muted">{r.type}</span>
                        <span className="min-w-0 break-all font-mono text-[13px]">{r.domain}</span>
                        <span className="ml-auto text-xs tabular-nums text-muted">{formatClock(r.updated_at)}</span>
                      </div>
                      <div className="flex min-w-0 items-center gap-1 pl-1">
                        <span className="break-all font-mono text-[13px]">{r.ip || '—'}</span>
                        <CopyIcon label="记录值" value={r.ip} />
                      </div>
                      {r.error && <p className="break-all text-xs text-danger">{recordError(r)}</p>}
                    </li>
                  )
                })}
              </ul>
            ) : (
              <p className="text-sm text-muted">还没有记录结果,首次检查完成后显示。</p>
            )}
          </div>
          <div className="flex flex-wrap gap-2 md:col-span-2">
            <Button size="sm" onClick={onLogs} aria-label={`查看「${task.name}」运行日志`}>
              运行日志
            </Button>
            <Button size="sm" onClick={onEdit} disabled={busy} aria-label={`编辑「${task.name}」`}>
              编辑
            </Button>
            <Button size="sm" variant="ghost" className="ml-auto text-danger" onClick={onDelete} disabled={busy} aria-label={`删除「${task.name}」`}>
              删除
            </Button>
          </div>
        </div>
      )}
    </li>
  )
}

function TaskLogs({ view, onClose }: { view: TaskView | null; onClose: () => void }) {
  const [last, setLast] = useState(view)
  if (view && view !== last) setLast(view)
  const id = view?.task.id
  const logs = useQuery({
    queryKey: ['ddns-logs', id],
    queryFn: () => api<{ events: LogEvent[] | null }>(`${taskPath(id!)}/logs`),
    enabled: !!id,
    refetchInterval: 3000,
  })
  const shown = view ?? last
  if (!shown) return null
  return (
    <Dialog open={!!view} onOpenChange={(o) => !o && onClose()} title={shown.task.name} description="运行日志" className="max-w-2xl">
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

// ───── DNS 账号 ─────

function Accounts({ data }: { data: DDNSData | undefined }) {
  const qc = useQueryClient()
  const [editor, setEditor] = useState<{ key: number; account: Account | null; open: boolean }>({ key: 0, account: null, open: false })
  const [busy, setBusy] = useState<string | null>(null)
  const { confirm: ask, confirmNode } = useConfirm()
  const accounts = data?.accounts ?? []
  const openEditor = (account: Account | null) => setEditor((e) => ({ key: e.key + 1, account, open: true }))

  async function check(a: Account) {
    setBusy(a.id)
    try {
      const r = await api<{ zones: string[] | null }>(`${accountPath(a.id)}/check`, { method: 'POST', timeout: 25000 })
      const zones = r?.zones ?? []
      toast.success(`「${a.name}」验证通过,可管理 ${zones.length} 个域名:${zones.slice(0, 5).join('、')}${zones.length > 5 ? ' 等' : ''}`)
    } catch (e) {
      toast.error(`「${a.name}」验证失败:${(e as Error).message}`)
    } finally {
      setBusy(null)
    }
  }
  async function remove(a: Account) {
    const ok = await ask({ title: '删除账号', body: `将删除账号「${a.name}」及其保存的 Token,此操作无法撤销。`, confirmLabel: '删除账号', danger: true })
    if (!ok) return
    setBusy(a.id)
    try {
      await api(accountPath(a.id), { method: 'DELETE' })
      toast.success('已删除账号')
      await qc.invalidateQueries({ queryKey: ['ddns'] })
    } catch (e) {
      toast.error((e as Error).message)
    } finally {
      setBusy(null)
    }
  }

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="max-w-2xl text-sm text-muted">服务商的凭据只在这里保存一份,DDNS 任务里选择账号即可;修改 Token 后,使用该账号的任务会自动重启。</p>
        <Button variant="primary" onClick={() => openEditor(null)} disabled={!data}>
          <Plus className="size-4" />
          添加账号
        </Button>
      </div>
      <Card className="overflow-hidden">
        {accounts.length > 0 ? (
          <ul className="divide-y divide-border">
            {accounts.map((a) => (
              <li key={a.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
                <div className="min-w-0 flex-1">
                  <div className="truncate font-medium">{a.name}</div>
                  <div className="text-xs text-muted">
                    {PROVIDERS[a.provider] ?? a.provider} · {a.api_token_set ? 'API Token 已保存' : '未设置 Token'} ·{' '}
                    {a.tasks ? `${a.tasks} 个任务使用中` : '未使用'}
                  </div>
                </div>
                <div className="flex gap-1">
                  <Button
                    size="sm"
                    variant="soft"
                    disabled={busy === a.id}
                    loading={busy === a.id}
                    onClick={() => void check(a)}
                    aria-label={`验证账号「${a.name}」`}
                  >
                    验证
                  </Button>
                  <Button size="sm" disabled={busy === a.id} onClick={() => openEditor(a)} aria-label={`编辑账号「${a.name}」`}>
                    编辑
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="text-danger"
                    disabled={busy === a.id || a.tasks > 0}
                    tooltip={a.tasks > 0 ? '还有任务在使用该账号,不能删除' : undefined}
                    onClick={() => void remove(a)}
                    aria-label={`删除账号「${a.name}」`}
                  >
                    删除
                  </Button>
                </div>
              </li>
            ))}
          </ul>
        ) : (
          <EmptyState
            title={data ? '还没有 DNS 账号' : '正在加载账号'}
            desc={data ? '添加 Cloudflare 账号后,DDNS 任务里直接选择即可,Token 只需填写一次。' : undefined}
            action={
              data ? (
                <Button variant="primary" onClick={() => openEditor(null)}>
                  添加账号
                </Button>
              ) : undefined
            }
          />
        )}
      </Card>
      {editor.key > 0 && (
        <AccountEditor
          key={editor.key}
          open={editor.open}
          onOpenChange={(open) => setEditor((e) => ({ ...e, open }))}
          account={editor.account}
          first={accounts.length === 0}
          onSaved={() => void qc.invalidateQueries({ queryKey: ['ddns'] })}
        />
      )}
      {confirmNode}
    </>
  )
}

function AccountEditor({
  open,
  onOpenChange,
  account,
  first,
  onSaved,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  account: Account | null
  first: boolean
  onSaved: () => void
}) {
  const initial = { name: account?.name ?? (first ? 'Cloudflare' : ''), provider: account?.provider ?? 'cloudflare', token: '' }
  const [d, setD] = useState(initial)
  const [error, setError] = useState('')
  const { confirm: ask, confirmNode } = useConfirm()
  const dirty = d.name !== initial.name || d.provider !== initial.provider || d.token !== ''
  const save = useMutation({
    mutationFn: (body: Record<string, unknown>) => api(account ? accountPath(account.id) : '/api/ddns/accounts', { method: account ? 'PUT' : 'POST', body }),
    onSuccess: () => {
      toast.success(account ? (d.token ? '已保存账号,使用它的任务已用新 Token 重启' : '已保存账号') : '已添加账号')
      onSaved()
      onOpenChange(false)
    },
    onError: (e: Error) => setError(e.message),
  })
  function submit(e: FormEvent) {
    e.preventDefault()
    const name = d.name.trim()
    const token = d.token.trim()
    if (!name) return setError('请输入账号名称。')
    if (!account && !token) return setError('请填写 API Token。')
    if (/\s/.test(token)) return setError('API Token 不能包含空格。')
    setError('')
    save.mutate({ name, provider: d.provider, ...(token && { api_token: token }) })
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
      title={account ? '编辑账号' : '添加账号'}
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
          <Button variant="primary" type="submit" form="account-form" loading={save.isPending}>
            保存账号
          </Button>
        </>
      }
    >
      <form id="account-form" onSubmit={submit} noValidate className="grid gap-4">
        <Field label="名称" required>
          <Input value={d.name} onChange={(e) => setD({ ...d, name: e.target.value })} maxLength={64} autoComplete="off" placeholder="例如 Cloudflare 主账号" />
        </Field>
        <Field label="类型">
          {/* 被任务引用时不能改类型,否则这些任务的配置会失效 */}
          <Select
            value={d.provider}
            onValueChange={(x) => setD({ ...d, provider: x })}
            disabled={!!account?.tasks}
            options={[{ value: 'cloudflare', label: 'Cloudflare' }]}
          />
        </Field>
        <Field label="API Token" hint="在 Cloudflare「我的个人资料 → API 令牌」用「编辑区域 DNS」模板创建。保存后不再显示。">
          <Input
            value={d.token}
            onChange={(e) => setD({ ...d, token: e.target.value })}
            type="password"
            autoComplete="new-password"
            maxLength={512}
            spellCheck={false}
            placeholder={account?.api_token_set ? '已保存,留空保留原 Token' : '需要 Zone:DNS:Edit 权限'}
          />
        </Field>
      </form>
      {confirmNode}
    </Dialog>
  )
}
