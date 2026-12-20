import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ChevronRight, Loader2 } from 'lucide-react'
import { useEffect, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { toast } from 'sonner'
import { Button, Card, Field, Input, Select, TopBar, cn } from '@star/ui'
import { api } from '../lib/api'

// ───── 接口数据(GET /api/diagnostics)─────

interface Sample {
  server: string
  server_endpoint?: string
  server_region?: string
  local_endpoint?: string
  mapped_endpoint?: string
  mapped_region?: string
  error?: string
}
interface Report {
  report?: { local_endpoint: string; mapping: string; filtering: string; samples: Sample[] | null }
  checked_at?: string
  responded: number
  endpoints: string[]
  regions: Record<string, string>
  verdict?: string
  distinct_ips: number
  picks?: { custom: boolean; count: number; options: { address: string; checked: boolean }[] }
}
interface DiagData {
  csrf: string
  busy: string
  code: string
  rendezvous: boolean
  verify: boolean
  webhook: boolean
  tcp_enabled: boolean
  region_version: string
  udp: Report
  tcp: Report
  tcp_mapping: { local_endpoint: string; mapped_endpoint?: string; stun_server?: string; keepalive: boolean; error?: string; checked_at?: string } | null
  punch: { public_endpoint?: string; peer_endpoint?: string; direct_udp_verified: boolean; finished_at: string } | null
  punch_error?: string
  punch_webhook?: string
  https: { https_url?: string; checked_at: string } | null
  https_error?: string
  probe_webhook?: string
  tcp_webhook?: string
  regions: Record<string, string>
}

let regionNames: Intl.DisplayNames | null = null
try {
  regionNames = new Intl.DisplayNames(['zh-CN'], { type: 'region' })
} catch {
  regionNames = null
}
const regionName = (code?: string) => {
  if (!code) return ''
  try {
    return regionNames?.of(code) ?? code
  } catch {
    return code
  }
}
const fullTime = new Intl.DateTimeFormat('zh-CN', {
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hourCycle: 'h23',
})
const when = (v?: string) => (v && !v.startsWith('0001-') && !Number.isNaN(Date.parse(v)) ? fullTime.format(new Date(v)) : '')

function Region({ code }: { code?: string }) {
  if (!code) return null
  return <span className="ml-1.5 rounded bg-surface-2 px-1.5 py-0.5 text-[11px] font-medium text-muted">{regionName(code)}</span>
}
const Mono = ({ children }: { children: ReactNode }) => <code className="break-all font-mono text-[13px]">{children}</code>

function Panel({ title, desc, action, children, className }: { title: string; desc: string; action?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <Card className={cn('grid content-start gap-4 p-5', className)}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="font-semibold">{title}</h2>
          <p className="mt-0.5 text-sm text-muted">{desc}</p>
        </div>
        {action}
      </div>
      {children}
    </Card>
  )
}
const Placeholder = ({ children }: { children: ReactNode }) => <p className="rounded-xl bg-surface-2 px-4 py-3 text-sm text-muted">{children}</p>
const Facts = ({ items }: { items: [string, ReactNode][] }) => (
  <dl className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,11rem),1fr))] gap-2">
    {items.map(([k, v]) => (
      <div key={k} className="min-w-0 rounded-xl bg-surface-2 px-3 py-2">
        <dt className="text-xs text-muted">{k}</dt>
        <dd className="mt-0.5 break-words text-sm font-medium">{v}</dd>
      </div>
    ))}
  </dl>
)

export default function DiagnosticsPage() {
  const qc = useQueryClient()
  const q = useQuery({
    queryKey: ['diagnostics'],
    queryFn: () => api<DiagData>('/api/diagnostics'),
    refetchInterval: (query) => (query.state.data?.busy ? 750 : query.state.data?.tcp_enabled ? 3000 : 5000),
  })
  const run = useMutation({
    mutationFn: ({ action, body }: { action: string; body?: unknown }) =>
      api<{ busy?: string; code?: string }>(`/api/diagnostics/${action}`, { method: 'POST', body }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['diagnostics'] }),
    onError: (e: Error) => toast.error(e.message),
  })
  const d = q.data
  const busy = !!d?.busy || run.isPending
  return (
    <div className="mx-auto grid w-full max-w-6xl gap-4 p-4 sm:p-6">
      <TopBar title="网络诊断" desc="检查公网映射、双方连通性和 HTTPS 验证结果。" />
      {d?.busy && (
        <p className="flex items-center gap-2 rounded-xl bg-accent-soft px-4 py-2.5 text-sm text-accent" role="status">
          <Loader2 className="size-4 animate-spin" />
          测试进行中 · {d.busy}
        </p>
      )}
      {q.isError && !d && <Placeholder>暂时无法获取检测状态,正在重试。</Placeholder>}
      {d && (
        <div className="grid gap-4 lg:grid-cols-2">
          <Panel
            className="lg:col-span-2"
            title="UDP 网络检测"
            desc="使用同一 UDP 套接字对比各服务器返回的映射。"
            action={
              <Button variant="primary" disabled={busy} onClick={() => run.mutate({ action: 'probe' })}>
                检测 UDP
              </Button>
            }
          >
            {d.udp.picks && <Picker protocol="udp" picks={d.udp.picks} busy={busy} onSave={(body) => run.mutate({ action: 'probe-config', body })} />}
            {d.udp.report ? (
              <>
                <Summary report={d.udp} label="UDP 映射" />
                <Samples samples={d.udp.report.samples} />
                <Facts
                  items={[
                    ['本地 UDP 套接字', <Mono>{d.udp.report.local_endpoint}</Mono>],
                    ...(when(d.udp.checked_at) ? ([['检测时间', when(d.udp.checked_at)]] as [string, ReactNode][]) : []),
                  ]}
                />
              </>
            ) : (
              <Placeholder>{d.busy ? '等待服务器返回检测结果。' : '尚无 UDP 检测结果。'}</Placeholder>
            )}
          </Panel>

          <Panel
            className="lg:col-span-2"
            title="TCP 网络检测"
            desc="与各服务器建立独立 TCP 连接,查看它们各自观察到的出口 IP 和端口。各连接的本地端口可能不同,公网入站是否可用仍需外部探针验证。"
            action={
              <Button variant="primary" disabled={busy} onClick={() => run.mutate({ action: 'probe-tcp' })}>
                检测 TCP
              </Button>
            }
          >
            {d.tcp.picks && <Picker protocol="tcp" picks={d.tcp.picks} busy={busy} onSave={(body) => run.mutate({ action: 'probe-config', body })} />}
            {d.tcp.report ? (
              <>
                <Summary report={d.tcp} label="TCP 地址" />
                <Samples samples={d.tcp.report.samples} />
                {when(d.tcp.checked_at) && <p className="text-xs text-muted">检测时间 {when(d.tcp.checked_at)}</p>}
              </>
            ) : (
              <Placeholder>尚无 TCP 检测结果。</Placeholder>
            )}
          </Panel>

          {d.tcp_enabled && (
            <Panel className="lg:col-span-2" title="TCP 映射和转发" desc="通过启动参数运行的 TCP 映射。">
              {d.tcp_mapping ? (
                <>
                  <Facts
                    items={[
                      ['本地监听', <Mono>{d.tcp_mapping.local_endpoint}</Mono>],
                      ['TCP 保活', d.tcp_mapping.keepalive ? '正常' : '未建立'],
                      ...(d.tcp_mapping.mapped_endpoint
                        ? ([
                            [
                              'STUN 外部 TCP 地址',
                              <>
                                <Mono>{d.tcp_mapping.mapped_endpoint}</Mono>
                                <Region code={d.regions[d.tcp_mapping.mapped_endpoint]} />
                              </>,
                            ],
                          ] as [string, ReactNode][])
                        : []),
                      ...(d.tcp_mapping.stun_server ? ([['探测服务器', <Mono>{d.tcp_mapping.stun_server}</Mono>]] as [string, ReactNode][]) : []),
                      ['检测时间', when(d.tcp_mapping.checked_at) || '—'],
                    ]}
                  />
                  {d.tcp_mapping.error && <p className="rounded-xl bg-warning-soft px-4 py-2.5 text-sm text-warning">本轮探测失败。{d.tcp_mapping.error}</p>}
                </>
              ) : (
                <Placeholder>正在建立保活并探测 TCP 映射。</Placeholder>
              )}
            </Panel>
          )}

          <Punch data={d} busy={busy} onRun={(action, body) => run.mutate({ action, body })} code={run.data?.code} />

          <Panel title="HTTPS 与发布" desc="查看外部探针结果和 Webhook 投递状态。">
            {d.https && (
              <>
                <p className="font-medium">外部探针已验证</p>
                <Facts
                  items={[
                    ['访问地址', <Mono>{d.https.https_url}</Mono>],
                    ['检测时间', when(d.https.checked_at)],
                  ]}
                />
              </>
            )}
            {d.https_error && <p className="rounded-xl bg-warning-soft px-4 py-2.5 text-sm text-warning">HTTPS 验证失败。{d.https_error}</p>}
            {d.verify ? (
              !d.https && !d.https_error && <Placeholder>等待外部 HTTPS 验证。</Placeholder>
            ) : (
              <Placeholder>配置外部探针后,可验证并发布浏览器 HTTPS 地址。</Placeholder>
            )}
            {d.probe_webhook && <p className="text-sm text-muted">{d.probe_webhook}</p>}
            {d.tcp_webhook && <p className="text-sm text-muted">{d.tcp_webhook}</p>}
            {d.webhook && !d.probe_webhook && !d.tcp_webhook && <p className="text-sm text-muted">等待可发布的检测结果。</p>}
          </Panel>
        </div>
      )}
      {d && (
        <p className="text-xs leading-relaxed text-muted">
          IP 所属国家或地区以离线数据库的网段归属为准。缺少标签时,可核对是否为私有地址或数据库未覆盖的地址。{' '}
          <a href="https://db-ip.com/" target="_blank" rel="noopener noreferrer" className="text-accent hover:underline">
            IP Geolocation by DB-IP
          </a>{' '}
          · Country Lite {d.region_version}
        </p>
      )}
    </div>
  )
}

function Summary({ report, label }: { report: Report; label: string }) {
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

function Samples({ samples }: { samples: Sample[] | null | undefined }) {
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

function Picker({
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

function Punch({ data: d, busy, code, onRun }: { data: DiagData; busy: boolean; code?: string; onRun: (action: string, body?: unknown) => void }) {
  const [role, setRole] = useState('A')
  const [pair, setPair] = useState(d.code)
  useEffect(() => {
    if (code) setPair(code)
  }, [code])
  return (
    <Panel title="双方 UDP 直连" desc="验证两台设备能否直接交换数据。">
      {d.rendezvous ? (
        <>
          <p className="text-sm text-muted">在两台工具上使用同一个新配对码,分别选择 A 和 B,并在 38 秒内启动测试。</p>
          <div className="flex flex-wrap items-end gap-2">
            <Button onClick={() => onRun('code')}>生成配对码</Button>
            <Field label="角色" className="w-24">
              <Select
                value={role}
                onValueChange={setRole}
                options={[
                  { value: 'A', label: 'A' },
                  { value: 'B', label: 'B' },
                ]}
              />
            </Field>
            <Field label="配对码" className="min-w-0 flex-1 basis-40">
              <Input value={pair} onChange={(e) => setPair(e.target.value)} autoComplete="off" spellCheck={false} maxLength={48} />
            </Field>
            <Button variant="primary" disabled={busy || !pair.trim()} onClick={() => onRun('punch', { role, code: pair.trim() })}>
              开始打洞
            </Button>
          </div>
          {d.punch && (
            <>
              <p className="text-sm">
                <strong>{d.punch.direct_udp_verified ? '已验证双方 UDP 直连' : '本次未验证直连'}</strong>
                <span className="text-muted"> · {when(d.punch.finished_at)}</span>
              </p>
              {(d.punch.public_endpoint || d.punch.peer_endpoint) && (
                <Facts
                  items={[
                    ...(d.punch.public_endpoint
                      ? ([
                          [
                            '协调服务器观察到的本端',
                            <>
                              <Mono>{d.punch.public_endpoint}</Mono>
                              <Region code={d.regions[d.punch.public_endpoint]} />
                            </>,
                          ],
                        ] as [string, ReactNode][])
                      : []),
                    ...(d.punch.peer_endpoint
                      ? ([
                          [
                            '对端',
                            <>
                              <Mono>{d.punch.peer_endpoint}</Mono>
                              <Region code={d.regions[d.punch.peer_endpoint]} />
                            </>,
                          ],
                        ] as [string, ReactNode][])
                      : []),
                  ]}
                />
              )}
            </>
          )}
          {d.punch_error && <p className="rounded-xl bg-warning-soft px-4 py-2.5 text-sm text-warning">{d.punch_error}</p>}
          {d.punch_webhook && <p className="text-sm text-muted">{d.punch_webhook}</p>}
        </>
      ) : (
        <Placeholder>
          启动时配置 <code className="font-mono">-rendezvous</code> 即可进行两端测试。
        </Placeholder>
      )}
    </Panel>
  )
}
