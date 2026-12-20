import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import { Badge, Button } from '@star/ui'
import { api } from '../../lib/api'
import { Facts, Mono, Panel, Placeholder, RunStatus, duration } from './shared'
import { Picker, Samples, Summary, type Report } from './stun'

// GET /api/diagnostics:STUN 检测是后台任务(同一时间只运行一项),结果和运行状态都在这里
export interface DiagState {
  busy: string
  region_version: string
  udp: Report
  tcp: Report
}
const UDP_JOB = '网络检测'
const TCP_JOB = 'TCP 网络检测'

interface Family {
  address?: string
  source?: string
  error?: string
  ms: number
  on_interface: boolean
}
export interface PublicIP {
  outbound_ipv4?: string
  ipv4: Family
  ipv6: Family
  interfaces: { name: string; addresses: string[] }[]
  carrier_nat: boolean
  verdicts: string[]
  /** 前端记录的完成时间 */
  at?: number
}
export const PUBLIC_IP_KEY = ['diag-public-ip']

export function PublicTab() {
  const qc = useQueryClient()
  const q = useQuery({
    queryKey: ['diagnostics'],
    queryFn: () => api<DiagState>('/api/diagnostics'),
    refetchInterval: (query) => (query.state.data?.busy ? 750 : 5000),
  })
  const run = useMutation({
    mutationFn: ({ action, body }: { action: string; body?: unknown }) => api(`/api/diagnostics/${action}`, { method: 'POST', body }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['diagnostics'] }),
    onError: (e: Error) => toast.error(e.message),
  })
  // 公网 IP 检测结果放进查询缓存,DNS 标签页用它对比解析结果
  const ip = useQuery<PublicIP | null>({ queryKey: PUBLIC_IP_KEY, queryFn: () => null, staleTime: Infinity, enabled: false })
  const checkIP = useMutation({
    mutationFn: () => api<PublicIP>('/api/diagnostics/public-ip', { method: 'POST', timeout: 30000 }),
    onSuccess: (data) => qc.setQueryData(PUBLIC_IP_KEY, { ...data, at: Date.now() }),
    onError: (e: Error) => toast.error(e.message),
  })

  const d = q.data
  const busy = d?.busy ?? ''
  // 另一项检测占用时,按钮旁说明原因
  const blocked = (job: string) => (busy && busy !== job ? `正在进行「${busy}」,结束后可检测` : undefined)

  return (
    <div className="grid gap-4">
      <Panel
        title="公网地址"
        desc="通过多个 IP 查询服务获取出口公网 IPv4 / IPv6,并与本机网卡地址对比,判断是否处在 NAT 或运营商级 NAT 之后。"
        status={<RunStatus running={checkIP.isPending} at={ip.data?.at} error={checkIP.error?.message} />}
        action={
          <Button variant="primary" onClick={() => checkIP.mutate()} loading={checkIP.isPending}>
            检测公网地址
          </Button>
        }
      >
        {ip.data ? <PublicIPResult data={ip.data} /> : <Placeholder>点击「检测公网地址」查看出口 IP 与 NAT 情况。</Placeholder>}
      </Panel>

      {d &&
        (['udp', 'tcp'] as const).map((p) => {
          const job = p === 'udp' ? UDP_JOB : TCP_JOB
          const report = d[p]
          const running = busy === job || (run.isPending && run.variables?.action === (p === 'udp' ? 'probe' : 'probe-tcp'))
          return (
            <Panel
              key={p}
              title={p === 'udp' ? 'UDP 映射(STUN)' : 'TCP 映射(STUN)'}
              desc={
                p === 'udp'
                  ? '用同一个 UDP 套接字询问多台 STUN 服务器,比较它们看到的外部地址:一致说明映射稳定,适合 UDP 穿透。'
                  : '与各 STUN 服务器分别建立 TCP 连接,查看各自观察到的出口 IP 和端口。公网入站是否可达仍需外部验证。'
              }
              status={<RunStatus running={running} at={report.checked_at} error={blocked(job)} idle="尚未检测" />}
              action={
                <Button variant="primary" disabled={!!busy || run.isPending} onClick={() => run.mutate({ action: p === 'udp' ? 'probe' : 'probe-tcp' })}>
                  检测 {p.toUpperCase()}
                </Button>
              }
            >
              {report.picks && (
                <Picker protocol={p} picks={report.picks} busy={!!busy || run.isPending} onSave={(body) => run.mutate({ action: 'probe-config', body })} />
              )}
              {report.report ? (
                <>
                  <Summary report={report} label={p === 'udp' ? 'UDP 映射' : 'TCP 地址'} />
                  <Samples samples={report.report.samples} />
                  {p === 'udp' && <p className="text-xs text-muted">本地 UDP 套接字 {report.report.local_endpoint}</p>}
                </>
              ) : (
                <Placeholder>{running ? '等待服务器返回检测结果。' : `尚无 ${p.toUpperCase()} 检测结果。`}</Placeholder>
              )}
            </Panel>
          )
        })}

      {d && (
        <p className="text-xs leading-relaxed text-muted">
          IP 所属国家或地区以离线数据库的网段归属为准,缺少标签时可核对是否为私有地址或数据库未覆盖的地址。{' '}
          <a href="https://db-ip.com/" target="_blank" rel="noopener noreferrer" className="text-accent hover:underline">
            IP Geolocation by DB-IP
          </a>{' '}
          · Country Lite {d.region_version}
        </p>
      )}
    </div>
  )
}

function PublicIPResult({ data }: { data: PublicIP }) {
  const family = (f: Family) =>
    f.address ? (
      <span className="grid gap-1">
        <span className="flex flex-wrap items-center gap-1.5">
          <Mono>{f.address}</Mono>
          <Badge tone={f.on_interface ? 'success' : 'neutral'}>{f.on_interface ? '在本机网卡上' : '经过 NAT'}</Badge>
        </span>
        <span className="text-xs font-normal text-muted">
          {f.source ? new URL(f.source).host : ''} · {duration(f.ms)}
        </span>
      </span>
    ) : (
      <span className="text-sm font-normal text-danger">{f.error || '未获取'}</span>
    )
  return (
    <>
      <Facts
        items={[
          ['公网 IPv4', family(data.ipv4)],
          ['公网 IPv6', family(data.ipv6)],
          ['出口网卡 IPv4', data.outbound_ipv4 ? <Mono>{data.outbound_ipv4}</Mono> : '—'],
        ]}
      />
      {data.carrier_nat && <p className="rounded-xl bg-warning-soft px-4 py-2.5 text-sm text-warning">检测到运营商级 NAT 地址(100.64.0.0/10)。</p>}
      <ul className="grid gap-1.5 text-sm">
        {data.verdicts.map((v) => (
          <li key={v} className="flex gap-2">
            <span className="mt-2 size-1.5 shrink-0 rounded-full bg-accent" />
            {v}
          </li>
        ))}
      </ul>
      {data.interfaces.length > 0 && (
        <details className="rounded-xl border border-border px-4 py-2.5 text-sm">
          <summary className="cursor-pointer font-medium">本机网卡地址 · {data.interfaces.length} 个网卡</summary>
          <ul className="mt-2 grid gap-1.5">
            {data.interfaces.map((i) => (
              <li key={i.name} className="grid gap-0.5 sm:grid-cols-[10rem_1fr]">
                <span className="text-muted">{i.name}</span>
                <span className="flex flex-wrap gap-x-3">
                  {i.addresses.map((a) => (
                    <Mono key={a}>{a}</Mono>
                  ))}
                </span>
              </li>
            ))}
          </ul>
        </details>
      )}
    </>
  )
}
