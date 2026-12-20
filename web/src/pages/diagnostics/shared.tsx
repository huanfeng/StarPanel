import { CircleAlert, CircleCheck, Loader2 } from 'lucide-react'
import type { ReactNode } from 'react'
import { Card, cn } from '@star/ui'

let regionNames: Intl.DisplayNames | null = null
try {
  regionNames = new Intl.DisplayNames(['zh-CN'], { type: 'region' })
} catch {
  regionNames = null
}
export const regionName = (code?: string) => {
  if (!code) return ''
  try {
    return regionNames?.of(code) ?? code
  } catch {
    return code
  }
}

const timeOnly = new Intl.DateTimeFormat('zh-CN', { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' })
const dateOnly = new Intl.DateTimeFormat('zh-CN', { year: 'numeric', month: '2-digit', day: '2-digit' })
export const validTime = (v?: string | number) => (typeof v === 'number' ? v > 0 : !!v && !v.startsWith('0001-') && !Number.isNaN(Date.parse(v)))
/** 今天只显示时分秒,其他日期带上日期。 */
export const shortTime = (v?: string | number) => {
  if (!validTime(v)) return ''
  const d = new Date(v!)
  return dateOnly.format(d) === dateOnly.format(new Date()) ? timeOnly.format(d) : `${dateOnly.format(d)} ${timeOnly.format(d)}`
}
export const dateText = (v?: string) => (validTime(v) ? dateOnly.format(new Date(v!)) : '')
export const duration = (ms?: number) => (ms === undefined ? '' : ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} 秒`)

export function Region({ code }: { code?: string }) {
  if (!code) return null
  return <span className="ml-1.5 rounded bg-surface-2 px-1.5 py-0.5 text-[11px] font-medium text-muted">{regionName(code)}</span>
}
export const Mono = ({ children, className }: { children: ReactNode; className?: string }) => (
  <code className={cn('break-all font-mono text-[13px]', className)}>{children}</code>
)

export const Placeholder = ({ children }: { children: ReactNode }) => <p className="rounded-xl bg-surface-2 px-4 py-3 text-sm text-muted">{children}</p>

export const Facts = ({ items }: { items: [string, ReactNode][] }) => (
  <dl className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,11rem),1fr))] gap-2">
    {items.map(([k, v]) => (
      <div key={k} className="min-w-0 rounded-xl bg-surface-2 px-3 py-2">
        <dt className="text-xs text-muted">{k}</dt>
        <dd className="mt-0.5 break-words text-sm font-medium">{v}</dd>
      </div>
    ))}
  </dl>
)

/** 操作按钮旁的检测状态:进行中 / 上次结果 / 失败。 */
export function RunStatus({
  running,
  runningText = '检测中…',
  at,
  ms,
  error,
  idle = '尚未检测',
}: {
  running?: boolean
  runningText?: string
  at?: string | number
  ms?: number
  error?: string
  idle?: string
}) {
  let body: ReactNode
  if (running)
    body = (
      <span className="inline-flex items-center gap-1.5 text-accent">
        <Loader2 className="size-3.5 animate-spin" />
        {runningText}
      </span>
    )
  else if (error)
    body = (
      <span className="inline-flex min-w-0 items-start gap-1.5 text-danger">
        <CircleAlert className="size-3.5 shrink-0" />
        <span className="break-words">{error}</span>
      </span>
    )
  else if (validTime(at))
    body = (
      <span className="inline-flex items-center gap-1.5">
        <CircleCheck className="size-3.5 text-success" />
        {shortTime(at)}
        {ms !== undefined && ` · ${duration(ms)}`}
      </span>
    )
  else body = idle
  return (
    <span role="status" className="min-w-0 text-xs text-muted">
      {body}
    </span>
  )
}

/** 卡片:标题 + 说明,右侧是操作按钮和它的状态。 */
export function Panel({
  title,
  desc,
  action,
  status,
  children,
  className,
}: {
  title: string
  desc?: ReactNode
  action?: ReactNode
  status?: ReactNode
  children?: ReactNode
  className?: string
}) {
  return (
    <Card className={cn('grid content-start gap-4 p-5', className)}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1 basis-60">
          <h2 className="font-semibold">{title}</h2>
          {desc && <p className="mt-0.5 text-sm text-muted">{desc}</p>}
        </div>
        {(action || status) && (
          <div className="flex min-w-0 max-w-full flex-wrap items-center justify-end gap-x-3 gap-y-1">
            {status}
            {action}
          </div>
        )}
      </div>
      {children}
    </Card>
  )
}

/** 快捷选择:把已有规则、站点、域名列成可点的小标签。 */
export function Picks({ label, items, onPick }: { label: string; items: { value: string; label?: string }[]; onPick: (v: string) => void }) {
  if (!items.length) return null
  return (
    <div className="flex flex-wrap items-center gap-1.5 text-xs">
      <span className="text-muted">{label}</span>
      {items.map((it) => (
        <button
          key={it.value}
          type="button"
          onClick={() => onPick(it.value)}
          className="max-w-full break-all rounded-full border border-border px-2.5 py-0.5 font-mono text-[12px] hover:border-accent hover:text-accent"
        >
          {it.label ?? it.value}
        </button>
      ))}
    </div>
  )
}

export const uniq = <T,>(items: T[], key: (t: T) => string) => {
  const seen = new Set<string>()
  return items.filter((t) => {
    const k = key(t)
    if (!k || seen.has(k)) return false
    seen.add(k)
    return true
  })
}
