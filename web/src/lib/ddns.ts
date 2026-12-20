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
  source: { type: SourceType; interface?: string; http_urls?: string[]; rule_id?: string }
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
  interfaces: { name: string; addresses: string[] | null }[]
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

  const source = { type: d.source_type, interface: '', http_urls: [] as string[], rule_id: '' }
  if (source.type === 'interface') {
    source.interface = d.source_interface
    if (!source.interface) throw new Error('请选择网卡。')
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
