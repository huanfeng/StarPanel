import { useQuery } from '@tanstack/react-query'
import { CircleAlert, Loader2 } from 'lucide-react'
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Badge, Card, LineChart, TopBar, Tooltip, cn } from '@star/ui'
import { DetailList } from '../components/common'
import { api } from '../lib/api'
import { formatUptime } from '../lib/format'
import { formatBytes } from '../lib/rules'
import { formatPercent, formatRate, lastMinutes, mergeSamples, rangeStats, sampleLabel, scaleBytes, type Sample, type SystemSnapshot } from '../lib/system'

const HISTORY_LIMIT = 720
const RANGES = [
  { value: 5, label: '5 分钟' },
  { value: 15, label: '15 分钟' },
  { value: 60, label: '1 小时' },
] as const

/** 首次取全部历史,之后每 5 秒只取新的采样并接到本地历史后面。 */
function useSystem() {
  const [history, setHistory] = useState<Sample[]>([])
  const lastAt = useRef<number | null>(null)
  const q = useQuery({
    queryKey: ['system'],
    queryFn: () => api<SystemSnapshot>(lastAt.current === null ? '/api/system' : `/api/system?since=${lastAt.current}`, { timeout: 8000 }),
    refetchInterval: 5000,
    staleTime: 0,
  })
  useEffect(() => {
    const data = q.data
    if (!data) return
    setHistory((prev) => mergeSamples(prev, data.history, HISTORY_LIMIT))
    const tail = data.history[data.history.length - 1]
    if (tail) lastAt.current = Date.parse(tail.at)
  }, [q.data])
  return { q, history }
}

function Stat({ label, value, sub, hint, tone }: { label: string; value: string; sub: ReactNode; hint: ReactNode; tone?: 'warning' }) {
  return (
    <Card className={cn('grid gap-1 p-4', tone === 'warning' && 'border-warning/40')}>
      <Tooltip content={hint}>
        <span className="w-fit text-sm text-muted underline decoration-dotted underline-offset-4" tabIndex={0}>
          {label}
        </span>
      </Tooltip>
      <span className="text-2xl font-semibold tabular-nums">{value}</span>
      <span className="text-xs text-muted tabular-nums">{sub}</span>
    </Card>
  )
}

function ChartCard({ title, desc, children }: { title: string; desc: string; children: ReactNode }) {
  return (
    <Card className="grid min-w-0 grid-cols-[minmax(0,1fr)] content-start gap-2 p-4">
      <div>
        <h2 className="text-sm font-semibold">{title}</h2>
        <p className="text-xs text-muted">{desc}</p>
      </div>
      {children}
    </Card>
  )
}

export default function SystemPage() {
  const { q, history } = useSystem()
  const [minutes, setMinutes] = useState<number>(15)
  const data = q.data
  const shown = lastMinutes(history, minutes)
  const labels = shown.map((s) => sampleLabel(s.at))
  const cur = data?.current
  const cpu = rangeStats(shown, (s) => s.cpu)
  const rss = rangeStats(shown, (s) => s.rss ?? s.go_memory)
  const conns = rangeStats(shown, (s) => s.connections)
  const cores = data ? data.host.cgroup_cpus || data.host.cpus : 0
  const memLimit = data?.host.cgroup_mem_limit || data?.host.mem_total
  // 内存与吞吐的两条线共用一个单位(按两者中的最大值选)
  const memRaw = [shown.map((s) => s.rss ?? s.go_memory), shown.map((s) => s.heap)]
  const mem = scaleBytes(memRaw.flat(), ['B', 'KB', 'MB', 'GB'])
  const rateRaw = [shown.map((s) => s.in_rate), shown.map((s) => s.out_rate)]
  const rate = scaleBytes(rateRaw.flat(), ['B/s', 'KB/s', 'MB/s', 'GB/s'])
  const split = (all: number[]) => [all.slice(0, shown.length), all.slice(shown.length)]
  const [memMain, memHeap] = split(mem.values)
  const [rateIn, rateOut] = split(rate.values)
  const fdRatio = data?.process.fds && data.process.fd_limit ? data.process.fds / data.process.fd_limit : 0

  return (
    <div className="mx-auto grid w-full max-w-6xl gap-4 p-4 sm:p-6">
      <TopBar
        title="运行状态"
        desc="StarPanel 进程自身的资源占用,每 5 秒采样一次,保留最近 1 小时(重启后重新开始)。"
        actions={q.isError && data ? <Badge tone="warning">连接中断,正在重试</Badge> : undefined}
      />
      {!data || !cur ? (
        <Card className="flex items-center gap-2 p-6 text-sm text-muted">
          {q.isError ? (
            <>
              <CircleAlert className="size-4 text-warning" /> 暂时无法读取运行状态,页面会自动重试
            </>
          ) : (
            <>
              <Loader2 className="size-4 animate-spin" /> 正在读取运行状态…
            </>
          )}
        </Card>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <Stat
              label="CPU"
              value={formatPercent(cur.cpu)}
              sub={`平均 ${formatPercent(cpu.avg)} · 峰值 ${formatPercent(cpu.peak)}`}
              hint={`进程 CPU 占用,100% 表示占满一个核心(与 top 一致)。可用 ${cores % 1 ? cores.toFixed(1) : cores} 核。平均与峰值统计所选时间范围。`}
              tone={cores && cur.cpu > cores * 80 ? 'warning' : undefined}
            />
            <Stat
              label="内存"
              value={formatBytes(cur.rss ?? cur.go_memory)}
              sub={`峰值 ${formatBytes(data.process.peak_rss ?? rss.peak)} · Go 堆 ${formatBytes(cur.heap)}`}
              hint={
                cur.rss
                  ? `常驻内存(RSS),即进程实际占用的物理内存。Go 堆是其中存放数据的部分。${memLimit ? `可用上限 ${formatBytes(memLimit)}。` : ''}`
                  : '此平台读不到常驻内存,显示 Go 运行时向系统申请的内存。'
              }
            />
            <Stat
              label="转发连接"
              value={String(cur.connections)}
              sub={`↓ ${formatRate(cur.in_rate)} · ↑ ${formatRate(cur.out_rate)}`}
              hint={`所有穿透与转发规则当前的连接数;下方为最近 5 秒的转发吞吐(↓ 收自公网客户端,↑ 发回客户端)。区间峰值 ${conns.peak} 个连接。`}
            />
            <Stat
              label="协程"
              value={String(cur.goroutines)}
              sub={
                data.process.fds
                  ? `文件描述符 ${data.process.fds}${data.process.fd_limit ? ` / ${data.process.fd_limit}` : ''}`
                  : `线程 ${data.process.threads ?? '—'}`
              }
              hint="Go 协程数:每个连接约占 2 个。连接已断开而协程或文件描述符持续上涨,通常意味着泄漏。"
              tone={fdRatio > 0.8 ? 'warning' : undefined}
            />
          </div>

          <div className="flex flex-wrap items-center gap-2" role="radiogroup" aria-label="时间范围">
            <span className="text-sm text-muted">时间范围</span>
            {RANGES.map((r) => (
              <button
                key={r.value}
                type="button"
                role="radio"
                aria-checked={minutes === r.value}
                onClick={() => setMinutes(r.value)}
                className={cn(
                  'h-8 rounded-lg border px-3 text-[13px] transition-colors',
                  minutes === r.value ? 'border-accent bg-accent-soft text-text' : 'border-border text-muted hover:bg-surface-hover',
                )}
              >
                {r.label}
              </button>
            ))}
            <span className="text-xs text-muted">已采样 {formatUptime((history.length * data.interval_ms) / 1000)}</span>
          </div>

          {shown.length < 2 ? (
            <Card className="p-6 text-sm text-muted">采样点还不够,稍等片刻会出现趋势图。</Card>
          ) : (
            <div className="grid gap-4 lg:grid-cols-2">
              <ChartCard title="CPU 占用" desc="100% = 一个核心">
                <LineChart
                  labels={labels}
                  series={[{ key: 'cpu', label: '进程 CPU', color: 'var(--accent)', values: shown.map((s) => s.cpu) }]}
                  format={formatPercent}
                />
              </ChartCard>
              <ChartCard title="内存" desc="常驻内存与其中的 Go 堆">
                <LineChart
                  labels={labels}
                  series={[
                    { key: 'rss', label: shown[0].rss ? '常驻内存' : 'Go 运行时', color: 'var(--accent)', values: memMain },
                    { key: 'heap', label: 'Go 堆', color: 'var(--text-muted)', values: memHeap },
                  ]}
                  format={mem.format}
                />
              </ChartCard>
              <ChartCard title="转发连接" desc="所有穿透与转发规则的当前连接数">
                <LineChart
                  labels={labels}
                  series={[{ key: 'conn', label: '连接数', color: 'var(--accent)', values: shown.map((s) => s.connections) }]}
                  format={(n) => String(Math.round(n))}
                />
              </ChartCard>
              <ChartCard title="转发吞吐" desc="每 5 秒的平均速率">
                <LineChart
                  labels={labels}
                  series={[
                    { key: 'in', label: '收(公网 → 目标)', color: 'var(--accent)', values: rateIn },
                    { key: 'out', label: '发(目标 → 公网)', color: 'var(--text-muted)', values: rateOut },
                  ]}
                  format={rate.format}
                />
              </ChartCard>
            </div>
          )}

          <div className="grid gap-4 lg:grid-cols-3">
            <ChartCard title="进程" desc={`PID ${data.process.pid}`}>
              <DetailList
                items={[
                  ['运行时间', formatUptime((Date.now() - Date.parse(data.started)) / 1000)],
                  ['累计 CPU', `${data.process.cpu_seconds.toFixed(1)} 秒`],
                  ['常驻内存', data.process.rss ? formatBytes(data.process.rss) : undefined],
                  ['内存峰值', data.process.peak_rss ? formatBytes(data.process.peak_rss) : undefined],
                  ['线程', data.process.threads ? String(data.process.threads) : undefined],
                  ['文件描述符', data.process.fds ? `${data.process.fds}${data.process.fd_limit ? ` / 上限 ${data.process.fd_limit}` : ''}` : undefined],
                ]}
              />
            </ChartCard>
            <ChartCard title="Go 运行时" desc={`${data.runtime.version} · GOMAXPROCS ${data.runtime.gomaxprocs}`}>
              <DetailList
                items={[
                  ['申请内存', formatBytes(data.runtime.memory)],
                  ['堆', `${formatBytes(data.runtime.heap_in_use)}(${data.runtime.heap_objects.toLocaleString()} 个对象)`],
                  ['下次 GC', `堆达到 ${formatBytes(data.runtime.heap_goal)} 时`],
                  ['协程栈', formatBytes(data.runtime.stacks)],
                  ['GC', `${data.runtime.gc_cycles.toLocaleString()} 次 · 暂停 P99 ${data.runtime.gc_pause_p99_ms.toFixed(2)} ms`],
                  ['GC CPU', `${formatPercent(data.runtime.gc_cpu_percent)}(占可用 CPU)`],
                  ['内存上限', data.runtime.memory_limit ? formatBytes(data.runtime.memory_limit) : undefined],
                ]}
              />
            </ChartCard>
            <ChartCard title="宿主与容器" desc={`${data.host.os}/${data.host.arch} · ${data.host.cpus} 核`}>
              <DetailList
                items={[
                  ['系统负载', data.host.load ? data.host.load.map((v) => v.toFixed(2)).join(' / ') : undefined],
                  ['系统内存', data.host.mem_total ? `可用 ${formatBytes(data.host.mem_available ?? 0)} / 共 ${formatBytes(data.host.mem_total)}` : undefined],
                  [
                    '容器内存',
                    data.host.cgroup_mem_limit
                      ? `已用 ${formatBytes(data.host.cgroup_mem_usage ?? 0)} / 上限 ${formatBytes(data.host.cgroup_mem_limit)}`
                      : data.host.cgroup_mem_usage
                        ? `已用 ${formatBytes(data.host.cgroup_mem_usage)}(未设上限)`
                        : undefined,
                  ],
                  ['容器 CPU', data.host.cgroup_cpus ? `限 ${data.host.cgroup_cpus.toFixed(1)} 核` : undefined],
                ]}
              />
            </ChartCard>
          </div>
        </>
      )}
    </div>
  )
}
