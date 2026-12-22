import { api } from './api'

// ───── 接口数据(GET /api/easytier)─────

export interface EasytierForm {
  hostname: string
  network_name: string
  network_secret: string
  dhcp: boolean
  ipv4: string
  listeners: string[]
  peers: string[]
  proxy_networks: string[]
  port_forwards: string[]
  no_tun: boolean
  private_mode: boolean
}
export interface RunStatus {
  state: 'stopped' | 'starting' | 'running' | 'backoff' | 'error'
  error?: string
  since?: string
  restarts: number
}
export interface EasytierConfig {
  id: string
  name: string
  enabled: boolean
  rev: number
  updated_at: string
  summary: EasytierForm
  secret_set: boolean
  warnings: string[]
  run: RunStatus
}
export interface EasytierProgram {
  version: string
  installed: boolean
  installing: boolean
  done: number
  total: number
  error?: string
  mirror: string
  /** 下载所用代理的 ID,空串表示不使用 */
  proxy: string
  asset: string
  url: string
  unsupported?: string
  tun_error?: string
}
export interface EasytierData {
  disabled?: boolean
  program?: EasytierProgram
  configs: EasytierConfig[]
}
export interface Revision {
  at: string
  toml: string
}
export interface EasytierSource {
  name: string
  rev: number
  toml: string
  form: EasytierForm
  history: Revision[]
}
export interface Peer {
  id: string
  hostname: string
  ipv4: string
  cost: string
  lat_ms: string
  loss_rate: string
  rx_bytes: string
  tx_bytes: string
  tunnel_proto: string
  nat_type: string
  version: string
}
export interface NetRoute {
  ipv4: string
  hostname: string
  proxy_cidrs: string
}
export interface Connector {
  url: { url: string }
  status: number
}
export interface NetworkStatus {
  peers: Peer[] | null
  routes: NetRoute[] | null
  connectors: Connector[] | null
}

export const configPath = (id: string) => `/api/easytier/configs/${encodeURIComponent(id)}`
export const loadSource = (id: string, secrets: boolean) => api<EasytierSource>(`${configPath(id)}/source${secrets ? '?secrets=1' : ''}`)

export const EMPTY_FORM: EasytierForm = {
  hostname: '',
  network_name: '',
  network_secret: '',
  dhcp: true,
  ipv4: '',
  listeners: [],
  peers: [],
  proxy_networks: [],
  port_forwards: [],
  no_tun: false,
  private_mode: true,
}

export const toLines = (text: string) =>
  text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)

/** 随机网络密钥:32 位字母数字,避开容易混淆的字符。 */
export function randomSecret(length = 32): string {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'
  const limit = 256 - (256 % chars.length)
  let out = ''
  while (out.length < length) {
    for (const b of crypto.getRandomValues(new Uint8Array(length))) {
      if (b < limit && out.length < length) out += chars[b % chars.length]
    }
  }
  return out
}

type Tone = 'neutral' | 'accent' | 'success' | 'danger' | 'warning'
export const RUN_STATES: Record<RunStatus['state'], [string, Tone]> = {
  stopped: ['未运行', 'neutral'],
  starting: ['启动中', 'accent'],
  running: ['运行中', 'success'],
  backoff: ['等待重启', 'warning'],
  error: ['无法运行', 'danger'],
}

/** 连接方式:Local 本机、p2p 直连、relay(n) 经其他节点中转。 */
export function peerRoute(cost: string): string {
  if (cost === 'Local') return '本机'
  if (cost === 'p2p') return '直连'
  const hops = /^relay\((\d+)\)$/.exec(cost)?.[1]
  return hops ? `中转(${hops} 跳)` : cost
}

/** 把同一节点的共享网段并入节点列表,按主机名和虚拟 IP 匹配。 */
export function peersWithNetworks(status: NetworkStatus): (Peer & { networks: string })[] {
  const key = (hostname: string, ipv4: string) => `${hostname}|${ipv4.split('/')[0]}`
  const nets = new Map((status.routes ?? []).map((r) => [key(r.hostname, r.ipv4), r.proxy_cidrs]))
  return (status.peers ?? []).map((p) => ({ ...p, networks: nets.get(key(p.hostname, p.ipv4)) ?? '' }))
}
