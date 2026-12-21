// 运行状态页:GET /api/system 的类型与纯函数(增量合并、区间统计、时间标签)。

export interface Sample {
  at: string
  /** 进程 CPU 占用,100 = 占满一个核心 */
  cpu: number
  rss?: number
  heap: number
  go_memory: number
  goroutines: number
  fds?: number
  connections: number
  /** 转发吞吐,字节/秒 */
  in_rate: number
  out_rate: number
}

export interface SystemSnapshot {
  started: string
  interval_ms: number
  current: Sample
  history: Sample[]
  process: { pid: number; cpu_seconds: number; rss?: number; peak_rss?: number; threads?: number; fds?: number; fd_limit?: number }
  runtime: {
    version: string
    gomaxprocs: number
    goroutines: number
    memory: number
    heap_in_use: number
    heap_objects: number
    heap_goal: number
    stacks: number
    gc_cycles: number
    gc_pause_p99_ms: number
    gc_cpu_percent: number
    memory_limit?: number
  }
  host: {
    os: string
    arch: string
    cpus: number
    load?: [number, number, number]
    mem_total?: number
    mem_available?: number
    cgroup_mem_limit?: number
    cgroup_mem_usage?: number
    cgroup_cpus?: number
  }
}

/** 把增量取到的新采样接到已有历史后面:按时间去重,只保留最近 limit 个。 */
export function mergeSamples(prev: Sample[], next: Sample[], limit: number): Sample[] {
  if (!next.length) return prev
  const last = prev.length ? Date.parse(prev[prev.length - 1].at) : -Infinity
  const merged = prev.concat(next.filter((s) => Date.parse(s.at) > last))
  return merged.length > limit ? merged.slice(merged.length - limit) : merged
}

/** 只保留最近 minutes 分钟内的采样(以最后一个采样的时间为准)。 */
export function lastMinutes(samples: Sample[], minutes: number): Sample[] {
  if (!samples.length) return samples
  const end = Date.parse(samples[samples.length - 1].at)
  const from = end - minutes * 60_000
  return samples.filter((s) => Date.parse(s.at) >= from)
}

/** 区间内的平均值与峰值;没有数据时为 0。 */
export function rangeStats(samples: Sample[], pick: (s: Sample) => number): { avg: number; peak: number } {
  if (!samples.length) return { avg: 0, peak: 0 }
  let sum = 0
  let peak = 0
  for (const s of samples) {
    const v = pick(s) || 0
    sum += v
    peak = Math.max(peak, v)
  }
  return { avg: sum / samples.length, peak }
}

const pad = (n: number) => String(n).padStart(2, '0')

/** 「月-日 时:分:秒」。图表横轴截掉前 5 个字符只显示时间,悬停提示显示完整值。 */
export function sampleLabel(at: string): string {
  const d = new Date(at)
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

export function formatPercent(value: number): string {
  if (!Number.isFinite(value)) return '—'
  return `${value < 10 ? value.toFixed(1) : Math.round(value)}%`
}

export function formatRate(bytesPerSecond: number): string {
  const units = ['B/s', 'KB/s', 'MB/s', 'GB/s']
  let v = Number(bytesPerSecond) || 0
  let u = 0
  while (v >= 1024 && u < units.length - 1) {
    v /= 1024
    u++
  }
  return `${u === 0 ? Math.round(v) : v.toFixed(v < 10 ? 2 : 1)} ${units[u]}`
}

/**
 * 按区间最大值选一个单位,把字节数换算成该单位下的数值,供图表画出整数刻度、短标签
 * (图表纵轴标签区很窄,"23.8 MB" 这类长标签会被截掉)。
 */
export function scaleBytes(values: number[], units: string[]): { values: number[]; unit: string; format: (n: number) => string } {
  const peak = Math.max(0, ...values)
  let u = 0
  while (peak >= 1024 ** (u + 1) && u < units.length - 1) u++
  const div = 1024 ** u
  const unit = units[u]
  return {
    values: values.map((v) => v / div),
    unit,
    format: (n) => `${n >= 10 || Number.isInteger(n) ? Math.round(n) : n.toFixed(1)} ${unit}`,
  }
}
