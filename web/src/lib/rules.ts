// STUN 穿透 / 端口转发规则:接口类型、表单草稿与校验(规则与旧版 rules.js 一致)。

import { formatClock } from './format'

export type RuleMode = 'stun' | 'forward'
export type Protocol = 'tcp' | 'udp'

export interface WebhookFields {
  webhook_url: string
  webhook_method?: string
  webhook_trigger?: string
  webhook_body?: string
  webhook_retries?: number
  webhook_retry_interval_seconds?: number
  webhook_timeout_seconds?: number
  webhook_retry_strategy?: string
  webhook_success_statuses?: string
  webhook_success_contains?: string
  webhook_bearer_token?: string
  webhook_headers?: Record<string, string>
  /** 回读校验:发送成功后读取此地址,确认接收方对外已是当前地址 */
  webhook_check_url?: string
  webhook_check_contains?: string
  webhook_bearer_token_set?: boolean
  webhook_header_names?: string[]
}

export interface Rule extends WebhookFields {
  id: string
  name: string
  enabled: boolean
  mode: RuleMode
  protocol: Protocol
  listen: string
  /** 转发规则的监听协议族:省略为 IPv4 */
  ip_version?: IPVersion
  interface: string
  target: string
  bind_only: boolean
  stun_servers: string[] | null
  keepalive_url: string
  interval_seconds: number
  natpmp_gateway: string
  firewall_auto: boolean
  tls_cert: string
  tls_key: string
  verify_url: string
  verify_disabled: boolean
  public_host: string
  upnp?: boolean
  upnp_gateway?: string
  max_connections?: number
  webhook_global?: boolean
  script?: string
}

export interface RuleStatus {
  phase: string
  local?: string
  mapped?: string
  network?: string
  keepalive?: string
  observer?: string
  gateway?: string
  upnp?: string
  /** confirmed:路由器回读确认;unconfirmed:路由器不支持回读;failed */
  upnp_state?: string
  /** 路由器报告的外网地址;upnp_double_nat 表示它是内网地址(上游还有一层 NAT) */
  upnp_external?: string
  upnp_double_nat?: boolean
  verification?: string
  https_url?: string
  webhook?: string
  /** sending / checking(回读确认中) / ok / failed:最近一次投递的结果 */
  webhook_state?: string
  /** 最近一次成功送达的地址(host:port)与时间;映射变化时不清空 */
  webhook_sent?: string
  webhook_sent_at?: string
  /** 回读校验确认接收方已生效的地址与时间 */
  webhook_checked?: string
  webhook_checked_at?: string
  webhook_error?: string
  webhook_error_at?: string
  error?: string
  checked_at?: string
  updated_at?: string
}

export interface Traffic {
  bytes_in: number
  bytes_out: number
  active: number
  total: number
}

export interface RuleEntry {
  rule: Rule
  status: RuleStatus
  traffic?: Traffic
}

export interface NetInterface {
  name: string
  addresses: string[] | null
}

export interface RulesData {
  csrf: string
  rules: RuleEntry[]
  interfaces: NetInterface[]
  global_webhook?: WebhookFields
  disabled?: boolean
}

export interface WebhookTestResult {
  ok: boolean
  method?: string
  status_code?: number
  elapsed_ms?: number
  matched?: boolean
  error?: string
}

// ───── 状态 ─────

export type Tone = 'neutral' | 'accent' | 'success' | 'danger' | 'warning'
export const PHASES: Record<string, [string, Tone]> = {
  disabled: ['已停用', 'neutral'],
  starting: ['正在启动', 'accent'],
  observed: ['已发现映射', 'warning'],
  reachable: ['公网连通', 'success'],
  error: ['异常', 'danger'],
}

export function phaseOf({ rule, status }: RuleEntry): string {
  return status?.phase && PHASES[status.phase] ? status.phase : rule.enabled ? 'starting' : 'disabled'
}

export function phaseLabel(entry: RuleEntry): [string, Tone] {
  const phase = phaseOf(entry)
  if (entry.rule.mode === 'forward' && phase === 'reachable') return ['本地监听正常', 'success']
  return PHASES[phase]!
}

export const LOG_KINDS: Record<RuleMode, Record<string, string>> = {
  stun: {
    lifecycle: '规则状态',
    probe: '连接检测',
    mapping: '公网映射',
    verification: '公网验证',
    webhook: 'Webhook',
    forwarding: '转发',
    gateway: '网关',
    script: '脚本',
  },
  forward: { lifecycle: '规则状态', probe: '连接检测', forwarding: '转发', gateway: '网关' },
}

// ───── 地址 ─────

export type IPVersion = '' | 'ipv6' | 'dual'
export const IP_VERSIONS: Record<IPVersion, string> = { '': 'IPv4', ipv6: 'IPv6', dual: 'IPv4 + IPv6' }

/** 方括号里的 IPv6 字面量(如 [2001:db8::1]);不细查分段,最终由后端校验。 */
export function bracketIPv6(value: string): boolean {
  return /^\[[0-9a-fA-F:.]*:[0-9a-fA-F:.]*\]$/.test(value)
}

export function ipv4(value: string): boolean {
  const parts = value.split('.')
  return parts.length === 4 && parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255)
}

export function endpoint(value: string): { host: string; port: number } | null {
  const m = /^(\[[^\]\s]+\]|[^:/\s]+):(\d{1,5})$/.exec(value)
  if (!m || Number(m[2]) > 65535) return null
  return { host: m[1]!, port: Number(m[2]) }
}

/** 0.0.0.0 表示自动选择默认出口网卡,[::] 表示所有 IPv6(双栈时含 IPv4)地址,端口 0 表示随机端口。 */
export function listenLabel(value: string, version: IPVersion = ''): string {
  const l = endpoint(value ?? '')
  if (!l) return value
  const port = l.port ? `:${l.port}` : ''
  if (l.host === '0.0.0.0') return l.port ? `自动${port}` : '自动'
  if (l.host === '[::]') return (version === 'dual' ? '所有 IPv4/IPv6' : '所有 IPv6') + port
  return value
}

export function externalHTTPS(value?: string): URL | null {
  try {
    const url = new URL(value ?? '')
    if (url.protocol === 'https:' && url.hostname && !url.username && !url.password) return url
  } catch {
    return null
  }
  return null
}

/** 自定义 Webhook 地址:家用内网接口常用 HTTP,因此也放行,并在界面提示明文风险。 */
export function webhookEndpoint(value: string): URL | null {
  try {
    const url = new URL(value)
    if ((url.protocol === 'https:' || url.protocol === 'http:') && url.hostname && !url.username && !url.password) return url
  } catch {
    return null
  }
  return null
}

// ───── 流量 ─────

export function formatBytes(value: number): string {
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let size = Number(value) || 0
  let unit = 0
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024
    unit++
  }
  return `${unit === 0 ? size : size.toFixed(size < 10 ? 2 : 1)} ${units[unit]}`
}

/** 收 = 从公网客户端收到并转给目标,发 = 从目标送回客户端。 */
export function trafficText({ rule, traffic: t }: RuleEntry): string {
  if (!t || (!t.total && !t.bytes_in && !t.bytes_out)) return rule.bind_only ? '' : '暂无转发流量'
  const unit = rule.protocol === 'udp' ? '会话' : '连接'
  return `收 ${formatBytes(t.bytes_in)} · 发 ${formatBytes(t.bytes_out)} · ${unit} ${t.active ?? 0}(累计 ${t.total ?? 0})`
}

export interface WebhookView {
  label: string
  tone: Tone
  /** 一句话说明外部是否拿到了当前地址 */
  summary: string
  lines: [string, string][]
}

/**
 * STUN 规则的 Webhook 状态。STUN 地址随时可能变化,Webhook 一旦失败外部就不知道新地址,
 * 所以这里比较「最近送达的地址」和「当前映射」,而不只看最后一次请求是否成功。
 */
export function webhookView({ rule, status: s }: RuleEntry, global: WebhookFields): WebhookView | null {
  if (rule.mode !== 'stun') return null
  if (!rule.webhook_global && !rule.webhook_url)
    return { label: '未配置', tone: 'neutral', summary: '未配置 Webhook:映射地址变化时外部不会收到通知。', lines: [] }
  if (!rule.enabled) return { label: '已停用', tone: 'neutral', summary: '规则已停用,不会发送 Webhook。', lines: [] }
  const trigger = rule.webhook_global ? global.webhook_trigger : rule.webhook_trigger
  const checkURL = rule.webhook_global ? global.webhook_check_url : rule.webhook_check_url
  const waitFor = trigger === 'mapped' ? '获得映射后发送' : '公网验证通过后发送'
  const mapped = s?.mapped
  const sent = s?.webhook_sent
  let view: Omit<WebhookView, 'lines'>
  const checked = !!mapped && s?.webhook_checked === mapped
  if (s?.webhook_state === 'sending') view = { label: '发送中', tone: 'accent', summary: s.webhook || '正在发送 Webhook' }
  else if (s?.webhook_state === 'checking') view = { label: '回读确认中', tone: 'accent', summary: s.webhook || '已发送,正在回读确认接收方已生效' }
  else if (s?.webhook_state === 'failed')
    view = { label: '发送失败', tone: 'danger', summary: sent ? `外部仍是旧地址 ${sent},当前映射未送达。` : '外部还没有收到任何地址。' }
  else if (mapped && sent === mapped)
    view = checked
      ? { label: '已确认', tone: 'success', summary: '外部已收到当前映射地址,并已回读确认生效。' }
      : { label: '已同步', tone: 'success', summary: checkURL ? '外部已收到当前映射地址。' : '外部已收到当前映射地址(未配置回读校验,只确认接收方返回成功)。' }
  else if (mapped) view = { label: '未同步', tone: 'warning', summary: `${sent ? `外部仍是旧地址 ${sent}` : '外部尚未收到地址'},${waitFor}。` }
  else view = { label: '等待映射', tone: 'neutral', summary: '尚未取得 STUN 映射,取得后发送。' }
  const lines: [string, string][] = [
    ['当前映射', mapped || '—'],
    ['外部已知', sent ? `${sent}(${formatClock(s?.webhook_sent_at)})` : '—'],
  ]
  if (checkURL) lines.push(['回读确认', s?.webhook_checked ? `${s.webhook_checked}(${formatClock(s.webhook_checked_at)})` : '—'])
  if (s?.webhook_error) lines.push(['最近失败', `${formatClock(s.webhook_error_at)} ${s.webhook_error}`])
  lines.push(['发送时机', waitFor], ['配置', rule.webhook_global ? '使用全局 Webhook' : '本规则单独配置'])
  return { ...view, lines }
}

/** 状态徽标悬停时显示的运行细节;空值不显示。 */
export function statusLines({ rule, status: s }: RuleEntry): [string, string][] {
  const lines: [string, string | undefined][] = [
    ['错误', s?.error],
    ['公网验证', rule.mode === 'stun' ? s?.verification : undefined],
    ['保活', s?.keepalive],
    ['网关', s?.gateway],
    ['UPnP', s?.upnp],
    ['路由器外网', s?.upnp_external ? `${s.upnp_external}${s.upnp_double_nat ? '(内网地址:双层 NAT,外层靠上游设备映射)' : ''}` : undefined],
    ['最近检测', formatClock(s?.checked_at)],
  ]
  return lines.filter((l): l is [string, string] => !!l[1])
}

export function targetText(rule: Rule): string {
  if (!rule.bind_only) return rule.target
  return rule.upnp && rule.target ? `路由器转发 → ${rule.target}` : '由路由器转发'
}

// ───── 表单草稿 ─────

/** 编辑框里的全部字段,一律保存为字符串/布尔,提交时再转换与校验。 */
export interface Draft {
  name: string
  protocol: Protocol
  enabled: boolean
  target: string
  listen: string // 端口转发:完整监听地址
  ip_version: IPVersion
  listenIP: string // STUN:可选 IP
  listenPort: string // STUN:可选端口
  interface: string
  bind_only: boolean
  upnp: boolean
  upnp_gateway: string
  natpmp_gateway: string
  firewall_auto: boolean
  stun_servers: string
  keepalive_url: string
  interval_seconds: string
  max_connections: string
  tls_cert: string
  tls_key: string
  verify_url: string
  public_host: string
  verify_disabled: boolean
  webhook_global: boolean
  webhook_url: string
  /** '' 表示「POST · 默认事件 JSON」 */
  webhook_method: string
  webhook_trigger: string
  webhook_body: string
  webhook_bearer_token: string
  webhook_headers: string
  webhook_timeout_seconds: string
  webhook_retries: string
  webhook_retry_interval_seconds: string
  webhook_retry_strategy: string
  webhook_success_statuses: string
  webhook_success_contains: string
  webhook_check_url: string
  webhook_check_contains: string
  script: string
}

export function webhookDraft(w: Partial<WebhookFields> | undefined, verifyURL?: string) {
  return {
    webhook_url: w?.webhook_url ?? '',
    webhook_method: w?.webhook_url ? (w.webhook_method ?? '') : 'POST',
    webhook_trigger: w?.webhook_trigger || (verifyURL ? 'verified' : 'mapped'),
    webhook_body: w?.webhook_body ?? '',
    webhook_bearer_token: w?.webhook_bearer_token ?? '',
    webhook_headers: formatHeaders(w?.webhook_headers),
    webhook_timeout_seconds: String(w?.webhook_timeout_seconds || 8),
    webhook_retries: String(w?.webhook_retries || 0),
    webhook_retry_interval_seconds: String(w?.webhook_retry_interval_seconds || 5),
    webhook_retry_strategy: w?.webhook_retry_strategy || 'fixed',
    webhook_success_statuses: w?.webhook_success_statuses ?? '',
    webhook_success_contains: w?.webhook_success_contains ?? '',
    webhook_check_url: w?.webhook_check_url ?? '',
    webhook_check_contains: w?.webhook_check_contains ?? '',
  }
}

export function draftFrom(rule: Rule | null): Draft {
  const l = endpoint(rule?.listen ?? '')
  return {
    name: rule?.name ?? '',
    protocol: rule?.protocol ?? 'tcp',
    enabled: rule?.enabled ?? true,
    target: rule?.target ?? '',
    // 双栈只填端口;IPv6 监听所有地址时也只显示端口
    listen: l && l.host === '[::]' ? String(l.port || '') : (rule?.listen ?? ''),
    ip_version: rule?.ip_version ?? '',
    listenIP: l && l.host !== '0.0.0.0' ? l.host : '',
    listenPort: l && l.port !== 0 ? String(l.port) : '',
    interface: rule?.interface ?? '',
    bind_only: !!rule?.bind_only,
    upnp: !!rule?.upnp,
    upnp_gateway: rule?.upnp_gateway ?? '',
    natpmp_gateway: rule?.natpmp_gateway ?? '',
    firewall_auto: !!rule?.firewall_auto,
    stun_servers: (rule?.stun_servers ?? []).join('\n'),
    keepalive_url: rule?.keepalive_url ?? '',
    interval_seconds: String(rule?.interval_seconds ?? 15),
    max_connections: rule?.max_connections ? String(rule.max_connections) : '',
    tls_cert: rule?.tls_cert ?? '',
    tls_key: rule?.tls_key ?? '',
    verify_url: rule?.verify_url ?? '',
    public_host: rule?.public_host ?? '',
    verify_disabled: !!rule?.verify_disabled,
    webhook_global: !!rule?.webhook_global,
    ...webhookDraft(rule ?? undefined, rule?.verify_url),
    script: rule?.script ?? '',
  }
}

/** 切换 IP 版本:监听地址与新版本不匹配时只保留端口,双栈规则不能指定网卡。 */
export function switchIPVersion(d: Draft, version: IPVersion): Draft {
  const l = endpoint(d.listen.trim())
  let listen = d.listen
  if (l && (version === 'dual' || (version === '' ? !ipv4(l.host) : !bracketIPv6(l.host)))) listen = l.port ? String(l.port) : ''
  return { ...d, ip_version: version, listen, interface: version === 'dual' ? '' : d.interface }
}

/** 规则已用到高级选项时直接打开高级模式,避免这些设置被隐藏。 */
export function usesAdvanced(rule: Rule | null): boolean {
  if (!rule) return false
  const l = endpoint(rule.listen ?? '')
  return Boolean(
    (l && (l.host !== '0.0.0.0' || l.port !== 0)) ||
    rule.interface ||
    rule.bind_only ||
    rule.upnp ||
    rule.natpmp_gateway ||
    rule.firewall_auto ||
    rule.stun_servers?.length ||
    rule.keepalive_url ||
    (rule.interval_seconds && rule.interval_seconds !== 15) ||
    rule.max_connections ||
    rule.tls_cert ||
    rule.verify_url ||
    rule.public_host ||
    rule.verify_disabled ||
    rule.script,
  )
}

/** 编辑框各字段的显示状态(与旧版 fieldState 一致)。 */
export function visibility(d: Draft, mode: RuleMode, simple: boolean) {
  const stun = mode === 'stun'
  const tcp = d.protocol === 'tcp'
  const bindOnly = stun && d.bind_only
  const upnpTarget = bindOnly && d.upnp
  const useGlobal = stun && d.webhook_global
  // 不使用全局配置时,Webhook 的全部参数一开始就显示(不必先填地址)
  const ownWebhook = stun && !useGlobal
  const custom = ownWebhook && d.webhook_method !== ''
  return {
    stun,
    tcp,
    bindOnly,
    simple: stun && simple,
    target: !bindOnly || upnpTarget,
    keepalive: stun && tcp,
    tls: tcp && !bindOnly,
    delivery: stun || tcp,
    publicHost: stun && tcp,
    useGlobal,
    ownWebhook,
    custom,
    hasBody: custom && d.webhook_method !== 'GET' && d.webhook_method !== 'HEAD',
    matchBody: custom && d.webhook_method !== 'HEAD',
    hasRetry: custom && Number(d.webhook_retries) > 0,
    plainHTTP: d.webhook_method !== '' && webhookEndpoint(d.webhook_url.trim().replace(/#\{[a-z_]+\}/g, '1'))?.protocol === 'http:',
  }
}

export type Pane = 'basic' | 'network' | 'webhook'
export class DraftError extends Error {
  pane: Pane
  constructor(message: string, pane: Pane) {
    super(message)
    this.pane = pane
  }
}

const SAMPLE: Record<string, string> = {
  ip: '198.51.100.1',
  port: '12345',
  address: '198.51.100.1:12345',
  rule_id: 'example-rule',
  rule_name: 'example-rule',
  protocol: 'tcp',
  event: 'tcp_mapping_observed',
}

/** 请求头对象 → 编辑框文本(每行「名称: 值」) */
export function formatHeaders(headers: Record<string, string> | undefined): string {
  return Object.entries(headers ?? {})
    .map(([name, value]) => `${name}: ${value}`)
    .join('\n')
}

export function parseHeaders(text: string): Record<string, string> {
  const headers: Record<string, string> = {}
  const names = new Set<string>()
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim()
    if (!line) continue
    const sep = line.indexOf(':')
    const name = line.slice(0, sep).trim()
    if (sep < 1 || !name || /\s/.test(name)) throw new DraftError('请求头格式应为「名称: 值」,每行一项。', 'webhook')
    if (names.has(name.toLowerCase())) throw new DraftError('请求头名称不能重复。', 'webhook')
    names.add(name.toLowerCase())
    headers[name] = line.slice(sep + 1).trim()
  }
  return headers
}

/** 读出 Webhook 相关字段写入 out;requireVerification 时检查「公网验证」触发条件的前提。 */
export function readWebhook(
  d: Draft,
  out: Record<string, unknown>,
  ctx: { verifyURL: string; protocol: Protocol; publicHost: string },
  requireVerification = true,
) {
  const method = d.webhook_method
  const trigger = method ? d.webhook_trigger : 'verified'
  const url = d.webhook_url.trim()
  const filled = method ? url.replace(/#\{([a-z_]+)\}/g, (ph, key: string) => SAMPLE[key] ?? ph) : url
  const parsed = method ? webhookEndpoint(filled) : externalHTTPS(filled)
  if (!parsed || parsed.hash) {
    throw new DraftError(method ? 'Webhook 地址须为有效的 HTTP 或 HTTPS URL。' : '默认事件 JSON 模式的 Webhook 地址须为 HTTPS URL。', 'webhook')
  }
  // 自定义请求:TCP 未填公开域名时做纯 TCP 握手验证;默认事件 JSON 仍要求 HTTPS 域名
  if (requireVerification && trigger === 'verified' && (!ctx.verifyURL || (!method && ctx.protocol === 'tcp' && !ctx.publicHost))) {
    throw new DraftError(
      method ? 'Webhook 触发条件为公网验证时,需要先配置公网验证服务。' : '默认事件 JSON 需要公网验证服务,TCP 规则还须填写公开 HTTPS 域名。',
      'webhook',
    )
  }
  out.webhook_url = url
  if (!method) {
    // 切换到默认事件 JSON 时清掉规则级认证
    out.webhook_bearer_token = ''
    out.webhook_headers = {}
    return
  }
  out.webhook_method = method
  out.webhook_trigger = trigger
  if (method !== 'GET' && method !== 'HEAD') out.webhook_body = d.webhook_body
  if (method !== 'HEAD') out.webhook_success_contains = d.webhook_success_contains
  out.webhook_timeout_seconds = Number(d.webhook_timeout_seconds) || 8
  out.webhook_success_statuses = d.webhook_success_statuses.trim()
  out.webhook_retries = Number(d.webhook_retries) || 0
  if ((out.webhook_retries as number) > 0) {
    out.webhook_retry_interval_seconds = Number(d.webhook_retry_interval_seconds)
    out.webhook_retry_strategy = d.webhook_retry_strategy
  }
  // 令牌和请求头随规则明文返回、预先填入:清空即表示删除
  out.webhook_bearer_token = d.webhook_bearer_token.trim().replace(/^Bearer\s+/i, '')
  out.webhook_headers = parseHeaders(d.webhook_headers.trim())
  const checkURL = d.webhook_check_url.trim()
  const checkContains = d.webhook_check_contains.trim()
  if (checkURL || checkContains) {
    const filled = checkURL.replace(/#\{([a-z_]+)\}/g, (ph, key: string) => SAMPLE[key] ?? ph)
    if (!webhookEndpoint(filled)) throw new DraftError('回读地址须为有效的 HTTP 或 HTTPS URL。', 'webhook')
    if (!checkContains.includes('#{')) throw new DraftError('回读期望内容须包含 #{port}、#{ip} 或 #{address} 等变量。', 'webhook')
  }
  out.webhook_check_url = checkURL
  out.webhook_check_contains = checkContains
}

/** 草稿 → 提交给后端的规则 JSON;不合法时抛出 DraftError(带所在分页)。 */
export function ruleFromDraft(d: Draft, mode: RuleMode, simple: boolean, hasGlobalWebhook: boolean): Record<string, unknown> {
  const v = visibility(d, mode, simple)
  const stun = v.stun
  let listen = d.listen.trim()
  const version: IPVersion = stun ? '' : d.ip_version
  // 只填端口:IPv4 自动选择出口网卡,IPv6/双栈监听本机所有地址
  if (!stun && /^\d{1,5}$/.test(listen)) listen = `${version ? '[::]' : '0.0.0.0'}:${listen}`
  if (stun) {
    const host = d.listenIP.trim()
    const port = d.listenPort.trim()
    if (host && !ipv4(host)) throw new DraftError('本地 IP 须为 IPv4 地址,留空自动。', 'network')
    if (port && (!/^\d{1,5}$/.test(port) || Number(port) > 65535)) throw new DraftError('本地端口须为 0 到 65535,留空随机。', 'network')
    listen = `${host || '0.0.0.0'}:${Number(port || 0)}`
  }
  const rule: Record<string, unknown> = {
    name: d.name.trim(),
    mode,
    protocol: d.protocol,
    listen,
    ip_version: version,
    interface: d.interface.trim(),
    target: v.target ? d.target.trim() : '',
    keepalive_url: v.keepalive ? d.keepalive_url.trim() : '',
    natpmp_gateway: stun ? d.natpmp_gateway.trim() : '',
    upnp_gateway: stun && d.upnp ? d.upnp_gateway.trim() : '',
    tls_cert: v.tls ? d.tls_cert.trim() : '',
    tls_key: v.tls ? d.tls_key.trim() : '',
    verify_url: stun ? d.verify_url.trim() : '',
    public_host: v.publicHost ? d.public_host.trim() : '',
    webhook_url: '',
    script: stun ? d.script.trim() : '',
    enabled: d.enabled,
    bind_only: v.bindOnly,
    firewall_auto: !version && d.firewall_auto,
    upnp: stun && d.upnp,
    verify_disabled: stun && d.verify_disabled,
    interval_seconds: Number(d.interval_seconds),
  }
  const maxConn = d.max_connections.trim() ? Number(d.max_connections.trim()) : 0
  if (!Number.isInteger(maxConn) || maxConn < 0 || maxConn > 4096) throw new DraftError('最大并发连接数需为 1 到 4096 的整数,留空使用默认值 1024。', 'network')
  rule.max_connections = maxConn
  const servers = stun
    ? d.stun_servers
        .split(/[,\r\n]+/)
        .map((s) => s.trim())
        .filter(Boolean)
    : []
  rule.stun_servers = servers
  const interval = rule.interval_seconds as number
  if (!Number.isInteger(interval) || interval < 5 || interval > 300) throw new DraftError('检测间隔须为 5 到 300 秒的整数。', 'network')

  const l = endpoint(listen)
  if (!rule.name) throw new DraftError('请输入规则名称。', 'basic')
  if (version === 'ipv6' && (!l || !bracketIPv6(l.host))) throw new DraftError('监听地址须为 [IPv6]:端口,也可以只填端口(监听本机所有 IPv6 地址)。', 'basic')
  if (version === 'dual' && (!l || l.host !== '[::]')) throw new DraftError('双栈监听本机所有地址,只需填写端口。', 'basic')
  if (version === 'dual' && rule.interface) throw new DraftError('双栈监听本机所有地址,不能指定网卡。', 'network')
  if (!version && (!l || !ipv4(l.host))) throw new DraftError('监听地址须为 IPv4:端口,0.0.0.0 表示自动选择。', stun ? 'network' : 'basic')
  if (!l) throw new DraftError('请填写有效的本地监听地址。', 'basic')
  if (l.port === 0 && rule.bind_only) throw new DraftError('仅建立映射需要在高级选项里填写固定的本地端口。', 'network')
  if ((!rule.bind_only || rule.upnp) && !endpoint(rule.target as string)?.port) throw new DraftError('请输入有效的转发目标 host:port。', 'basic')
  if (rule.bind_only && rule.upnp && !ipv4(endpoint(rule.target as string)!.host)) throw new DraftError('配合 UPnP 时转发目标须为局域网 IPv4:端口。', 'basic')
  if (rule.natpmp_gateway && !ipv4(rule.natpmp_gateway as string)) throw new DraftError('NAT-PMP 网关须为 IPv4 地址。', 'network')
  if (rule.upnp_gateway && !ipv4(rule.upnp_gateway as string)) throw new DraftError('UPnP 网关须为 IPv4 地址,留空自动发现。', 'network')
  if (servers.some((s) => !endpoint(s)?.port)) throw new DraftError('请为每台 STUN 服务器填写有效的 host:port。', 'network')
  if (Boolean(rule.tls_cert) !== Boolean(rule.tls_key)) throw new DraftError('请同时填写 TLS 证书和私钥路径。', 'network')
  if (rule.verify_url && !externalHTTPS(rule.verify_url as string)) throw new DraftError('公网验证服务须使用 HTTPS。', 'network')
  if (stun && d.webhook_global) {
    if (!hasGlobalWebhook) throw new DraftError('尚未设置全局 Webhook,请先把一份 Webhook 配置保存为全局。', 'webhook')
    rule.webhook_global = true
  } else if (stun && d.webhook_url.trim()) {
    readWebhook(d, rule, { verifyURL: rule.verify_url as string, protocol: d.protocol, publicHost: rule.public_host as string })
  }
  return rule
}
