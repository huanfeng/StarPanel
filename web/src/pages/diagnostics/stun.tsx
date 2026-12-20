import { ChevronRight } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Button } from '@star/ui'
import { Mono, Region } from './shared'

// STUN 检测结果的展示组件(GET /api/diagnostics 的 udp / tcp 字段)。

export interface Sample {
  server: string
  server_endpoint?: string
  server_region?: string
  local_endpoint?: string
  mapped_endpoint?: string
  mapped_region?: string
  error?: string
}
export interface Report {
  report?: { local_endpoint: string; mapping: string; filtering: string; samples: Sample[] | null }
  checked_at?: string
  responded: number
  endpoints: string[]
  regions: Record<string, string>
  verdict?: string
  distinct_ips: number
  picks?: { custom: boolean; count: number; options: { address: string; checked: boolean }[] }
}

export function Summary({ report, label }: { report: Report; label: string }) {
  const total = report.report?.samples?.length ?? 0
  return (
    <div className="grid gap-2 rounded-xl border border-accent/20 bg-accent-soft/40 px-4 py-3">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <strong>{report.responded ? `已获得外部 ${label}` : `未获得外部 ${label}`}</strong>
        <span className="text-xs text-muted">
          {report.responded} / {total} 台服务器返回有效结果
        </span>
      </div>
      {report.endpoints.length > 0 && (
        <ul className="flex flex-wrap gap-2">
          {report.endpoints.map((e) => (
            <li key={e} className="rounded-lg bg-surface px-2 py-1">
              <Mono>{e}</Mono>
              <Region code={report.regions[e]} />
            </li>
          ))}
        </ul>
      )}
      {report.verdict && <p className="text-sm text-muted">{report.verdict}</p>}
      {total === 0 && <p className="text-sm text-muted">当前没有启用诊断服务器。</p>}
      {report.distinct_ips > 1 && <p className="text-sm text-muted">各服务器观察到的出口 IP 不一致。可按节点核对线路或代理设置。</p>}
    </div>
  )
}

export function Samples({ samples }: { samples: Sample[] | null | undefined }) {
  if (!samples?.length) return null
  return (
    <div className="overflow-hidden rounded-xl border border-border">
      <div className="grid grid-cols-[minmax(0,2fr)_minmax(0,3fr)] gap-3 bg-surface-2 px-3 py-2 text-xs text-muted">
        <span>STUN 服务器</span>
        <span>观察到的外部地址或错误</span>
      </div>
      <ul className="divide-y divide-border">
        {samples.map((s, i) => (
          <li key={`${s.server}-${i}`} className="grid grid-cols-[minmax(0,2fr)_minmax(0,3fr)] gap-3 px-3 py-2 text-sm">
            <div className="min-w-0">
              <Mono>{s.server}</Mono>
              {s.server_endpoint === s.server ? (
                <Region code={s.server_region} />
              ) : (
                s.server_endpoint && (
                  <div className="text-xs text-muted">
                    <Mono>{s.server_endpoint}</Mono>
                    <Region code={s.server_region} />
                  </div>
                )
              )}
            </div>
            <div className="min-w-0">
              {s.mapped_endpoint ? (
                <>
                  <Mono>{s.mapped_endpoint}</Mono>
                  <Region code={s.mapped_region} />
                </>
              ) : (
                <span className="break-words text-danger">失败 · {s.error}</span>
              )}
              {s.local_endpoint && (
                <div className="text-xs text-muted">
                  本地 <Mono>{s.local_endpoint}</Mono>
                </div>
              )}
            </div>
          </li>
        ))}
      </ul>
    </div>
  )
}

export function Picker({
  protocol,
  picks,
  busy,
  onSave,
}: {
  protocol: 'udp' | 'tcp'
  picks: NonNullable<Report['picks']>
  busy: boolean
  onSave: (body: { protocol: string; source: string; servers: string[] }) => void
}) {
  const [custom, setCustom] = useState(picks.custom)
  const [checked, setChecked] = useState(() => new Set(picks.options.filter((o) => o.checked).map((o) => o.address)))
  const [open, setOpen] = useState(false)
  // 收起时跟随服务端的最新选择
  useEffect(() => {
    if (open) return
    setCustom(picks.custom)
    setChecked(new Set(picks.options.filter((o) => o.checked).map((o) => o.address)))
  }, [picks, open])
  return (
    <details className="group rounded-xl border border-border px-4 py-2.5" open={open} onToggle={(e) => setOpen((e.target as HTMLDetailsElement).open)}>
      <summary className="flex cursor-pointer list-none items-center gap-1 text-sm font-medium">
        <ChevronRight className="size-4 shrink-0 transition-transform group-open:rotate-90" />
        {protocol.toUpperCase()} 诊断服务器 · {picks.custom ? '自定义' : '跟随默认'} · {picks.count} 台
      </summary>
      <div className="mt-3 grid gap-3">
        <div className="flex flex-wrap gap-4 text-sm" role="radiogroup" aria-label="诊断服务器来源">
          {[
            [false, '跟随默认'],
            [true, '自定义选择'],
          ].map(([value, label]) => (
            <label key={String(value)} className="flex cursor-pointer items-center gap-2">
              <input type="radio" className="accent-accent" checked={custom === value} onChange={() => setCustom(value as boolean)} />
              {label as string}
            </label>
          ))}
        </div>
        {picks.options.length > 0 ? (
          <div className="grid max-h-56 grid-cols-[repeat(auto-fill,minmax(min(100%,15rem),1fr))] gap-x-3 gap-y-1 overflow-auto">
            {picks.options.map((o) => (
              <label key={o.address} className="flex min-w-0 cursor-pointer items-baseline gap-2 text-sm">
                <input
                  type="checkbox"
                  className="accent-accent"
                  checked={checked.has(o.address)}
                  onChange={(e) => {
                    const next = new Set(checked)
                    if (e.target.checked) next.add(o.address)
                    else next.delete(o.address)
                    setChecked(next)
                    setCustom(true)
                  }}
                />
                <Mono>{o.address}</Mono>
              </label>
            ))}
          </div>
        ) : (
          <p className="text-sm text-muted">
            可在{' '}
            <Link to="/traversal?tab=settings" className="text-accent hover:underline">
              STUN 穿透 › STUN 服务器
            </Link>{' '}
            添加候选服务器。
          </p>
        )}
        <p className="text-xs text-muted">此选择仅用于网络诊断。穿透规则的生效列表在 STUN 服务器页设置。</p>
        <div>
          <Button
            size="sm"
            disabled={busy}
            onClick={() => {
              onSave({
                protocol,
                source: custom ? 'custom' : 'inherit',
                servers: custom ? picks.options.map((o) => o.address).filter((a) => checked.has(a)) : [],
              })
              setOpen(false)
            }}
          >
            保存并检测
          </Button>
        </div>
      </div>
    </details>
  )
}
