import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ChevronRight, Plus } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { useSearchParams } from 'react-router-dom'
import { toast } from 'sonner'
import { Badge, Button, Card, DISCARD_CONFIRM, Dialog, Field, Input, Select, Switch, TopBar, cn, useConfirm } from '@star/ui'
import { EmptyState, FeatureOff, LogView, StatusBadge, type LogEvent } from '../../components/common'
import { Tabs } from '../../components/Tabs'
import { api } from '../../lib/api'
import { formatClock } from '../../lib/format'
import { PHASES, PROVIDERS, RECORD_RESULTS, VERSIONS, phaseOf, sourceText, type Account, type DDNSData, type TaskView } from '../../lib/ddns'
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
        <div className="grid gap-3 lg:grid-cols-2">
          {tasks.map((v) => (
            <TaskCard
              key={v.task.id}
              view={v}
              data={data!}
              busy={busy.has(v.task.id)}
              onToggle={() => action.mutate({ view: v, kind: 'toggle' })}
              onRun={() => action.mutate({ view: v, kind: 'run' })}
              onLogs={() => setLogsFor(v)}
              onEdit={() => openEditor(v)}
              onDelete={() => void remove(v)}
            />
          ))}
        </div>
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

function TaskCard({
  view,
  data,
  busy,
  onToggle,
  onRun,
  onLogs,
  onEdit,
  onDelete,
}: {
  view: TaskView
  data: DDNSData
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
  const facts: [string, string | undefined, string?][] = [
    ['IP 来源', `${sourceText(task, data.rules)} · ${VERSIONS[task.ip_version] ?? task.ip_version} · 每 ${task.interval_seconds} 秒`],
    ...(task.ip_version !== 'ipv6' ? ([['IPv4', status?.ipv4 || '—', 'font-mono']] as [string, string, string][]) : []),
    ...(task.ip_version !== 'ipv4' ? ([['IPv6', status?.ipv6 || '—', 'font-mono']] as [string, string, string][]) : []),
    ['最近结果', status?.last_result ? (RECORD_RESULTS[status.last_result]?.[0] ?? status.last_result) : '—'],
    ['最近检查', formatClock(status?.checked_at) || '—'],
  ]
  return (
    <Card className="grid content-start gap-3 p-4">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 className="truncate font-semibold">{task.name}</h3>
          <p className="text-xs text-muted">{provider + (account && account.name !== provider ? ` · ${account.name}` : '')}</p>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <StatusBadge label={label} tone={tone} />
          <Switch checked={task.enabled} disabled={busy} onCheckedChange={onToggle} aria-label={`启用「${task.name}」`} />
        </div>
      </div>
      <div className="flex flex-wrap gap-1.5">
        {(task.domains ?? []).map((x) => (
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
        {status?.error && (
          <div className="contents">
            <dt className="text-muted">错误</dt>
            <dd className="min-w-0 break-words text-danger">{status.error}</dd>
          </div>
        )}
      </dl>
      {records.length > 0 && (
        <details className="group rounded-xl border border-border px-3 py-2">
          <summary className="flex cursor-pointer list-none items-center gap-1 text-sm font-medium">
            <ChevronRight className="size-4 transition-transform group-open:rotate-90" />
            域名记录({records.length})
          </summary>
          <ul className="mt-2 grid gap-2">
            {records.map((r, i) => {
              const [rl, rt] = RECORD_RESULTS[r.result] ?? [r.result, 'neutral' as const]
              return (
                <li key={`${r.domain}-${r.type}-${i}`} className="text-sm">
                  <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
                    <Badge tone={rt}>{rl}</Badge>
                    <span className="font-mono">
                      {r.domain} · {r.type}
                    </span>
                    <span className="ml-auto tabular-nums">{formatClock(r.updated_at)}</span>
                  </div>
                  <p className="mt-0.5 break-all font-mono text-[13px]">{[r.ip, r.error].filter(Boolean).join(' · ') || '—'}</p>
                </li>
              )
            })}
          </ul>
        </details>
      )}
      <div className="flex flex-wrap gap-2 border-t border-border pt-3">
        <Button size="sm" variant="soft" onClick={onRun} disabled={!task.enabled || busy} aria-label={`立即更新「${task.name}」`}>
          立即更新
        </Button>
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
    </Card>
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
