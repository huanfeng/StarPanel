// 动态域名:接口类型、表单草稿与校验(规则与旧版 ddns.js 一致)。

import { parseHeaders } from './rules'

export type IPVersion = 'ipv4' | 'ipv6' | 'both'
export type SourceType = 'interface' | 'http' | 'rule'
export type Provider = 'cloudflare' | 'webhook'

export interface Task {
  id: string
  name: string
  enabled: boolean
  provider: Provider
  ip_version: IPVersion
  domains: string[]
  interval_seconds: number
  source: { type: SourceType; interface?: string; pick?: '' | 'index' | 'match'; index?: number; match?: string[]; http_urls?: string[]; rule_id?: string }
  account?: string
  cloudflare: { zone_id?: string; ttl?: number; proxied?: boolean; srv_names?: string[] }
  webhook: {
    url?: string
    method?: string
    body?: string
    bearer_token_set?: boolean
    header_names?: string[]
    retries?: number
    retry_interval_seconds?: number
    timeout_seconds?: number
    retry_strategy?: string
    success_statuses?: string
    success_contains?: string
  }
}

export interface RecordStatus {
  domain: string
  type: string
  ip?: string
  result: string
  error?: string
  updated_at?: string
}

export interface TaskView {
  task: Task
  status: {
    phase: string
    ipv4?: string
    ipv6?: string
    last_result?: string
    error?: string
    checked_at?: string
    updated_at?: string
    records: RecordStatus[] | null
  }
}

export interface Account {
  id: string
  name: string
  provider: string
  api_token_set: boolean
  tasks: number
}

export interface StunRuleRef {
  id: string
  name: string
  address: string
  verified: boolean
  probed: boolean
}

export interface DDNSData {
  csrf: string
  tasks: TaskView[]
  accounts: Account[]
  interfaces: NetInterface[]
  rules: StunRuleRef[]
  default_http_urls?: { ipv4: string[]; ipv6: string[] }
  disabled?: boolean
}

export type Tone = 'neutral' | 'accent' | 'success' | 'danger' | 'warning'
export const PHASES: Record<string, [string, Tone]> = {
  starting: ['启动中', 'accent'],
  checking: ['检测中', 'accent'],
  ok: ['正常', 'success'],
  error: ['异常', 'danger'],
  disabled: ['已停用', 'neutral'],
}
export const PROVIDERS: Record<string, string> = { cloudflare: 'Cloudflare', webhook: 'Webhook' }
export const VERSIONS: Record<IPVersion, string> = { ipv4: 'IPv4', ipv6: 'IPv6', both: 'IPv4 + IPv6' }
export const RECORD_RESULTS: Record<string, [string, Tone]> = {
  created: ['已创建', 'success'],
  updated: ['已更新', 'success'],
  unchanged: ['无变化', 'neutral'],
  error: ['失败', 'danger'],
}

export function phaseOf({ task, status }: TaskView): string {
  if (!task.enabled) return 'disabled'
  return status?.phase && PHASES[status.phase] ? status.phase : 'starting'
}

export function sourceText(task: Task, rules: StunRuleRef[]): string {
  const s = task.source ?? {}
  switch (s.type) {
    case 'interface':
      if (s.pick === 'index') return `网卡 ${s.interface || '—'} · 第 ${s.index} 个地址`
      if (s.pick === 'match') return `网卡 ${s.interface || '—'} · 匹配 ${(s.match ?? []).join('、')}`
      return `网卡 ${s.interface || '—'}`
    case 'rule': {
      const r = rules.find((x) => x.id === s.rule_id)
      return `STUN 规则 ${r ? r.name : s.rule_id || '—'}`
    }
    case 'http':
      return s.http_urls?.length ? `HTTP 查询(${s.http_urls.length} 个自定义地址)` : 'HTTP 查询(内置列表)'
    default:
      return '—'
  }
}

export type Family = 'ipv4' | 'ipv6'
export interface Candidate {
  address: string
  flag?: string
}
export interface NetInterface {
  name: string
  addresses: string[] | null
  flags?: Record<string, string>
  /** 各协议族可发布的公网地址,已按选择顺序排列 */
  candidates?: Partial<Record<Family, Candidate[] | null>>
}
export const FLAG_LABELS: Record<string, string> = { temporary: '临时地址', deprecated: '已弃用' }
export type Pick = 'smart' | 'index' | 'match'
export const MAX_PICK_INDEX = 16

/** 解析 IPv4/IPv6 文本为字节数组;不合法返回 null。 */
function ipBytes(text: string): number[] | null {
  if (!text.includes(':')) {
    const parts = text.split('.')
    if (parts.length !== 4 || !parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) return null
    return parts.map(Number)
  }
  if (text.includes('%') || (text.match(/::/g) ?? []).length > 1) return null
  const [head, tail] = text.includes('::') ? text.split('::') : [text, undefined]
  const groups = (s: string | undefined) => (s ? s.split(':') : [])
  const h = groups(head)
  const t = groups(tail)
  const fill = tail === undefined ? 0 : 8 - h.length - t.length
  if (fill < 0 || (tail === undefined && h.length !== 8)) return null
  const all = [...h, ...Array(fill).fill('0'), ...t]
  if (!all.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) return null
  return all.flatMap((g) => [parseInt(g, 16) >> 8, parseInt(g, 16) & 255])
}

/** 地址匹配规则:网段(CIDR)、单个地址,或 IPv6 接口 ID(后 64 位,如 ::1234)。规则与后端一致。 */
export function parsePattern(text: string): { family: Family; test: (addr: string) => boolean } | null {
  const [base, bitsText, extra] = text.trim().split('/')
  if (extra !== undefined || !base) return null
  const bytes = ipBytes(base)
  if (!bytes) return null
  const family: Family = bytes.length === 4 ? 'ipv4' : 'ipv6'
  const max = bytes.length * 8
  const suffix = bitsText === undefined && family === 'ipv6' && bytes.slice(0, 8).every((b) => b === 0)
  if (suffix && bytes.every((b) => b === 0)) return null
  const bits = bitsText === undefined ? max : /^\d{1,3}$/.test(bitsText) ? Number(bitsText) : -1
  if (bits < 0 || bits > max) return null
  const test = (addr: string) => {
    const a = ipBytes(addr)
    if (!a || a.length !== bytes.length) return false
    if (suffix) return a.slice(8).every((b, i) => b === bytes[8 + i])
    for (let i = 0; i < bits; i++) {
      const mask = 128 >> (i % 8)
      if ((a[i >> 3]! & mask) !== (bytes[i >> 3]! & mask)) return false
    }
    return true
  }
  return { family, test }
}

/** 按任务的选择方式,算出某协议族会采用的候选序号(从 0 开始);没有可用地址返回 -1。 */
export function pickedIndex(list: Candidate[], pick: Pick, index: number, match: string[], family: Family): number {
  if (list.length === 0) return -1
  if (pick === 'index') return index >= 1 && index <= list.length ? index - 1 : -1
  if (pick === 'match') {
    const patterns = match.map(parsePattern).filter((p) => p && p.family === family)
    if (patterns.length) return list.findIndex((c) => patterns.some((p) => p!.test(c.address)))
  }
  return 0
}

export const stripPrefix = (a: string) => String(a).replace(/\/\d+$/, '')
export const isV6 = (a: string) => a.includes(':')

// ───── 表单 ─────

export interface Draft {
  name: string
  enabled: boolean
  ip_version: IPVersion
  interval_seconds: string
  domains: string
  source_type: SourceType
  source_interface: string
  source_pick: Pick
  source_index: string
  source_match: string
  http_urls: string
  source_rule: string
  provider: Provider
  account: string
  cf_zone_id: string
  cf_ttl: string
  cf_proxied: boolean
  cf_srv_names: string
  wh_url: string
  wh_method: string
  wh_body: string
  wh_bearer_token: string
  wh_clear_token: boolean
  wh_headers: string
  wh_clear_headers: boolean
  wh_retries: string
  wh_retry_interval_seconds: string
  wh_timeout_seconds: string
  wh_retry_strategy: string
  wh_success_statuses: string
  wh_success_contains: string
}

export function draftFrom(task: Task | null, accounts: Account[]): Draft {
  const s = task?.source
  const cf = task?.cloudflare ?? {}
  const wh = task?.webhook ?? {}
  const usable = accounts.filter((a) => a.provider === 'cloudflare')
  return {
    name: task?.name ?? '',
    enabled: task?.enabled ?? true,
    ip_version: task?.ip_version ?? 'ipv4',
    interval_seconds: String(task?.interval_seconds ?? 300),
    domains: (task?.domains ?? []).join('\n'),
    source_type: s?.type ?? 'http',
    source_interface: s?.interface ?? '',
    source_pick: s?.pick || 'smart',
    source_index: String(s?.index || 1),
    source_match: (s?.match ?? []).join('\n'),
    http_urls: (s?.http_urls ?? []).join('\n'),
    source_rule: s?.rule_id ?? '',
    provider: task?.provider ?? 'cloudflare',
    // 只有一个账号时新建任务直接选中它
    account: task ? (task.provider === 'cloudflare' ? (task.account ?? '') : '') : usable.length === 1 ? usable[0]!.id : '',
    cf_zone_id: cf.zone_id ?? '',
    cf_ttl: String(cf.ttl || 1),
    cf_proxied: !!cf.proxied,
    cf_srv_names: (cf.srv_names ?? []).join('\n'),
    wh_url: wh.url ?? '',
    wh_method: wh.method || 'POST',
    wh_body: wh.body ?? '',
    wh_bearer_token: '',
    wh_clear_token: false,
    wh_headers: '',
    wh_clear_headers: false,
    wh_retries: String(wh.retries ?? 0),
    wh_retry_interval_seconds: String(wh.retry_interval_seconds || 5),
    wh_timeout_seconds: String(wh.timeout_seconds || 8),
    wh_retry_strategy: wh.retry_strategy || 'fixed',
    wh_success_statuses: wh.success_statuses ?? '',
    wh_success_contains: wh.success_contains ?? '',
  }
}

const lines = (text: string) =>
  text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)

function httpURL(value: string): boolean {
  try {
    const url = new URL(value)
    return (url.protocol === 'https:' || url.protocol === 'http:') && !!url.hostname && !url.username && !url.password
  } catch {
    return false
  }
}

const DOMAIN = /^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i

export function taskFromDraft(d: Draft, id: string | null, hasAccounts: boolean): Record<string, unknown> {
  const name = d.name.trim()
  if (!name) throw new Error('请输入任务名称。')
  const domains = lines(d.domains)
  if (domains.length === 0) throw new Error('请至少填写一个域名。')
  const bad = domains.find((x) => !DOMAIN.test(x))
  if (bad) throw new Error(`域名格式不正确:${bad}`)
  if (new Set(domains.map((x) => x.toLowerCase())).size !== domains.length) throw new Error('域名不能重复。')
  const interval = Number(d.interval_seconds)
  if (!Number.isInteger(interval) || interval < 30 || interval > 86400) throw new Error('检查间隔须为 30 到 86400 秒。')

  const source: Task['source'] = { type: d.source_type, interface: '', http_urls: [] as string[], rule_id: '' }
  if (source.type === 'interface') {
    source.interface = d.source_interface
    if (!source.interface) throw new Error('请选择网卡。')
    if (d.source_pick === 'index') {
      const index = Number(d.source_index)
      if (!Number.isInteger(index) || index < 1 || index > MAX_PICK_INDEX) throw new Error(`地址序号须为 1 到 ${MAX_PICK_INDEX} 的整数。`)
      source.pick = 'index'
      source.index = index
    } else if (d.source_pick === 'match') {
      const match = lines(d.source_match)
      if (match.length === 0 || match.length > 8) throw new Error('请填写 1 到 8 条地址匹配规则。')
      const bad = match.find((m) => !parsePattern(m))
      if (bad) throw new Error(`地址匹配规则不正确:${bad}`)
      source.pick = 'match'
      source.match = match
    }
  } else if (source.type === 'http') {
    source.http_urls = lines(d.http_urls)
    if (source.http_urls.length > 8) throw new Error('最多填写 8 个 HTTP 查询地址。')
    if (source.http_urls.some((u) => !httpURL(u))) throw new Error('HTTP 查询地址须为有效的 http(s) URL。')
  } else {
    source.rule_id = d.source_rule
    if (!source.rule_id) throw new Error('请选择 STUN 规则。')
  }

  const task: Record<string, unknown> = {
    name,
    enabled: d.enabled,
    provider: d.provider,
    ip_version: d.ip_version,
    domains,
    interval_seconds: interval,
    source,
  }
  if (id !== null) task.id = id

  if (d.provider === 'cloudflare') {
    const ttl = Number(d.cf_ttl)
    if (!Number.isInteger(ttl) || ttl < 1 || ttl > 86400) throw new Error('TTL 须为 1 到 86400 的整数(1 表示自动)。')
    if (!d.account) throw new Error(hasAccounts ? '请选择 Cloudflare 账号。' : '请先在「DNS 账号」标签页添加 Cloudflare 账号。')
    task.account = d.account
    task.cloudflare = {
      zone_id: d.cf_zone_id.trim(),
      ttl,
      proxied: d.cf_proxied,
      srv_names:
        d.source_type === 'rule'
          ? d.cf_srv_names
              .split(/[\s,]+/)
              .map((x) => x.trim())
              .filter(Boolean)
          : [],
    }
  } else {
    const url = d.wh_url.trim()
    if (!url) throw new Error('请输入 Webhook 请求地址。')
    if (!httpURL(url.replace(/#\{[a-z_]+\}/g, 'x'))) throw new Error('Webhook 地址须为有效的 http(s) URL。')
    const wh: Record<string, unknown> = {
      url,
      method: d.wh_method,
      body: d.wh_method === 'GET' ? '' : d.wh_body,
      timeout_seconds: Number(d.wh_timeout_seconds) || 8,
      retries: Number(d.wh_retries) || 0,
      retry_interval_seconds: Number(d.wh_retry_interval_seconds) || 5,
      retry_strategy: d.wh_retry_strategy,
      success_statuses: d.wh_success_statuses.trim(),
      success_contains: d.wh_success_contains,
    }
    const bearer = d.wh_bearer_token.trim().replace(/^Bearer\s+/i, '')
    if (bearer || d.wh_clear_token) wh.bearer_token = bearer
    const headerText = d.wh_headers.trim()
    if (headerText || d.wh_clear_headers) wh.headers = parseHeaders(headerText)
    task.webhook = wh
  }
  return task
}
