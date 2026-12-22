import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Copy, PowerOff, RefreshCw } from 'lucide-react'
import { useMemo, useState, type ReactNode } from 'react'
import { toast } from 'sonner'
import { Badge, Button, Card, Input, Select, cn, copyText } from '@star/ui'
import { api } from '../lib/api'

// 各功能页共用的小组件:功能关闭提示、详情列表、可复制的值、运行日志、空状态。

type Tone = 'neutral' | 'accent' | 'success' | 'danger' | 'warning'

/** 功能被关闭时整页显示的提示,带「打开」按钮。 */
export function FeatureOff({ name, label }: { name: string; label: string }) {
  const qc = useQueryClient()
  const on = useMutation({
    mutationFn: () => api(`/api/features/${name}`, { method: 'PUT', body: { enabled: true } }),
    onSuccess: () => {
      toast.success(`${label}已开启`)
      void qc.invalidateQueries()
    },
    onError: (e: Error) => toast.error(e.message),
  })
  return (
    <Card className="flex flex-col items-center gap-3 px-6 py-12 text-center">
      <PowerOff className="size-7 text-muted" />
      <h2 className="text-base font-semibold">{label}当前已关闭</h2>
      <p className="text-sm text-muted">打开后即可配置和使用,已有配置会保留。</p>
      <Button variant="primary" loading={on.isPending} onClick={() => on.mutate()}>
        打开
      </Button>
    </Card>
  )
}

/** 列表为空、筛选无结果或读取失败时的占位。 */
export function EmptyState({ title, desc, action }: { title: string; desc?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-2 px-6 py-12 text-center">
      <h3 className="font-semibold">{title}</h3>
      {desc && <p className="max-w-md text-sm text-muted">{desc}</p>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  )
}

/** 等宽显示的值 + 复制按钮;值为空显示「—」。 */
export function Copyable({ label, value }: { label: string; value?: string }) {
  if (!value) return <span className="text-muted">—</span>
  return (
    <span className="inline-flex max-w-full items-center gap-1">
      <code className="min-w-0 break-all font-mono text-[13px]">{value}</code>
      <Button
        size="icon"
        variant="ghost"
        className="size-7 shrink-0"
        aria-label={`复制${label}`}
        tooltip={`复制${label}`}
        onClick={async () => {
          if (await copyText(value)) toast.success(`已复制${label}`)
          else toast.error('无法写入剪贴板,可选中后手动复制')
        }}
      >
        <Copy className="size-3.5" />
      </Button>
    </span>
  )
}

/** 列表行里的小号复制按钮(只有图标),放在地址等值后面。 */
export function CopyIcon({ label, value, className }: { label: string; value?: string; className?: string }) {
  if (!value) return null
  return (
    <Button
      size="icon"
      variant="ghost"
      className={cn('size-6 shrink-0 text-muted hover:text-text', className)}
      aria-label={`复制${label}`}
      tooltip={`复制${label}:${value}`}
      onClick={async (e) => {
        e.stopPropagation()
        if (await copyText(value)) toast.success(`已复制${label}:${value}`)
        else toast.error('无法写入剪贴板,可选中后手动复制')
      }}
    >
      <Copy className="size-3" />
    </Button>
  )
}

/** 悬停提示里的键值行(提示框是深色背景,键用半透明)。 */
export function HintLines({ title, lines = [], children }: { title?: ReactNode; lines?: [string, ReactNode][]; children?: ReactNode }) {
  return (
    <div className="grid gap-1">
      {title && <div className="font-medium">{title}</div>}
      {lines.length > 0 && (
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-2.5 gap-y-0.5">
          {lines.map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="opacity-60">{k}</dt>
              <dd className="min-w-0 break-all">{v}</dd>
            </div>
          ))}
        </dl>
      )}
      {children}
    </div>
  )
}

/** 详情键值列表;值为空(undefined/''/false)的项不显示。 */
export function DetailList({ items }: { items: [string, ReactNode][] }) {
  const shown = items.filter(([, v]) => v !== undefined && v !== null && v !== '' && v !== false)
  return (
    <dl className="grid grid-cols-[minmax(5.5rem,auto)_minmax(0,1fr)] gap-x-4 gap-y-2 text-sm">
      {shown.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-muted">{k}</dt>
          <dd className={cn('min-w-0 break-words', k === '错误' && 'text-danger')}>{v}</dd>
        </div>
      ))}
    </dl>
  )
}

export function StatusBadge({ label, tone }: { label: string; tone: Tone }) {
  return (
    <Badge tone={tone}>
      <span className="size-1.5 rounded-full bg-current" aria-hidden />
      {label}
    </Badge>
  )
}

// ───── 运行日志 ─────

export interface LogEvent {
  at?: string
  time?: string
  level: string
  kind: string
  message: string
}

const LEVELS: Record<string, [string, Tone]> = {
  info: ['信息', 'neutral'],
  success: ['成功', 'success'],
  warn: ['警告', 'warning'],
  error: ['错误', 'danger'],
}
const logTime = new Intl.DateTimeFormat('zh-CN', {
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hourCycle: 'h23',
})

/** 日志列表(最新在前),带级别、事件类型筛选和关键字搜索。 */
export function LogView({
  events,
  kinds,
  loading,
  error,
  onReload,
  reloading,
  className,
}: {
  events: LogEvent[] | undefined
  kinds: Record<string, string>
  loading?: boolean
  error?: string
  onReload?: () => void
  reloading?: boolean
  className?: string
}) {
  const [level, setLevel] = useState('all')
  const [kind, setKind] = useState('all')
  const [query, setQuery] = useState('')
  const hasKinds = Object.keys(kinds).length > 0
  const all = useMemo(() => events ?? [], [events])
  const shown = useMemo(() => {
    const q = query.trim().toLowerCase()
    return all
      .filter((e) => (level === 'all' || e.level === level) && (kind === 'all' || e.kind === kind) && (!q || e.message.toLowerCase().includes(q)))
      .reverse()
  }, [all, level, kind, query])
  const summary = error
    ? error
    : loading && !events
      ? '正在读取日志…'
      : all.length === 0
        ? '暂无运行日志。'
        : shown.length === 0
          ? '没有匹配的日志。'
          : `显示 ${shown.length} / ${all.length} 条 · 最新在前`
  return (
    <div className={cn('grid grid-cols-[minmax(0,1fr)] gap-3', className)}>
      <div className={cn('grid grid-cols-2 gap-2', hasKinds ? 'sm:grid-cols-[8rem_9rem_minmax(0,1fr)_auto]' : 'sm:grid-cols-[8rem_minmax(0,1fr)_auto]')}>
        <Select
          value={level}
          onValueChange={setLevel}
          options={[{ value: 'all', label: '全部级别' }, ...Object.entries(LEVELS).map(([value, [label]]) => ({ value, label }))]}
        />
        {hasKinds && (
          <Select
            value={kind}
            onValueChange={setKind}
            options={[{ value: 'all', label: '全部事件' }, ...Object.entries(kinds).map(([value, label]) => ({ value, label }))]}
          />
        )}
        <Input
          type="search"
          aria-label="搜索日志"
          placeholder="搜索日志,例如超时"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          className={cn(hasKinds ? 'col-span-2 sm:col-span-1' : '')}
        />
        {onReload && (
          <Button variant="secondary" onClick={onReload} loading={reloading} className="col-span-2 sm:col-span-1">
            <RefreshCw className="size-4" />
            刷新
          </Button>
        )}
      </div>
      <p className={cn('text-xs', error ? 'text-danger' : 'text-muted')} role="status">
        {summary}
      </p>
      <ol className="grid grid-cols-[minmax(0,1fr)] gap-2">
        {shown.map((e, i) => {
          const when = e.at ?? e.time
          const d = when ? new Date(when) : null
          const [lvl, tone] = LEVELS[e.level] ?? LEVELS.info!
          return (
            <li key={`${when}-${i}`} className="rounded-xl border border-border bg-surface-2/40 px-3 py-2">
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
                <Badge tone={tone}>{lvl}</Badge>
                <span>{kinds[e.kind] ?? e.kind}</span>
                <time dateTime={when} className="ml-auto tabular-nums">
                  {d && !Number.isNaN(d.valueOf()) ? logTime.format(d) : ''}
                </time>
              </div>
              <p className="mt-1 whitespace-pre-wrap [overflow-wrap:anywhere] text-sm">{e.message}</p>
            </li>
          )
        })}
      </ol>
    </div>
  )
}

/** 表单分区标题 */
export function Section({ title, children, className }: { title?: string; children: ReactNode; className?: string }) {
  return (
    <section className={cn('grid content-start gap-4', className)}>
      {title && <h3 className="text-sm font-semibold text-text">{title}</h3>}
      {children}
    </section>
  )
}

/** 复选框 + 文案(Switch 不适合表单里的普通勾选项) */
export function Check({
  checked,
  onChange,
  children,
  disabled,
}: {
  checked: boolean
  onChange: (v: boolean) => void
  children: ReactNode
  disabled?: boolean
}) {
  return (
    <label className={cn('flex cursor-pointer items-start gap-2 text-sm', disabled && 'cursor-not-allowed opacity-50')}>
      <input
        type="checkbox"
        className="mt-0.5 size-4 shrink-0 accent-accent"
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
      />
      <span>{children}</span>
    </label>
  )
}
