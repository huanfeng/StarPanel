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
  // 高级选项:空值、0 和 false 表示使用默认行为
  vpn_listen: string
  vpn_cidr: string
  socks5: string
  manual_routes: string[]
  exit_nodes: string[]
  enable_exit_node: boolean
  dev_name: string
  mtu: number
  default_protocol: string
  latency_first: boolean
  disable_p2p: boolean
  disable_encryption: boolean
  disable_ipv6: boolean
  enable_kcp: boolean
  enable_quic: boolean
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
  vpn_listen: '',
  vpn_cidr: '',
  socks5: '',
  manual_routes: [],
  exit_nodes: [],
  enable_exit_node: false,
  dev_name: '',
  mtu: 0,
  default_protocol: '',
  latency_first: false,
  disable_p2p: false,
  disable_encryption: false,
  disable_ipv6: false,
  enable_kcp: false,
  enable_quic: false,
}

export type Purpose = 'create' | 'join' | 'import'

/** 新建配置的初始内容:创建网络时本机作为入口,加入网络时只主动连接。 */
export function startForm(purpose: Purpose, tunAvailable: boolean): EasytierForm {
  const base = { ...EMPTY_FORM, no_tun: !tunAvailable }
  if (purpose !== 'create') return base
  return { ...base, network_secret: randomSecret(), dhcp: false, ipv4: '10.126.126.1/24', listeners: ['tcp://0.0.0.0:11010', 'udp://0.0.0.0:11010'] }
}

export const MORE_KEYS = ['proxy_networks', 'listeners', 'port_forwards', 'no_tun'] as const
export const ADVANCED_KEYS = [
  'vpn_listen',
  'socks5',
  'manual_routes',
  'exit_nodes',
  'enable_exit_node',
  'dev_name',
  'mtu',
  'default_protocol',
  'latency_first',
  'disable_p2p',
  'disable_encryption',
  'disable_ipv6',
  'enable_kcp',
  'enable_quic',
] as const

/** 折叠分组里已设置的项数,折叠时也能看出里面有内容。 */
export const countSet = (values: object, keys: readonly string[]) =>
  keys.filter((k) => {
    const v = (values as Record<string, unknown>)[k]
    return Array.isArray(v) ? v.length > 0 : !!v
  }).length

// ───── 添加设备 ─────

export type DeviceKind = 'client' | 'server' | 'site'
export interface EasytierDevice {
  hostname: string
  kind: DeviceKind
  ipv4: string
  proxy_networks: string[]
  created_at: string
}
export interface DeviceInfo {
  entries: string[]
  ipv4: string
  devices: EasytierDevice[]
}
export interface DeviceConfig {
  form: EasytierForm
  toml: string
  compose: string
}
export const DEVICE_KINDS: Record<DeviceKind, { label: string; hint: string }> = {
  client: { label: '电脑或手机', hint: '只访问这个网络,不共享自己所在的内网。' },
  server: { label: '服务器', hint: '例如 VPS。会监听 11010 端口,有公网地址时也能作为其他设备的入口。' },
  site: { label: '另一处内网', hint: '例如家里或办公室的常开主机。网络里的设备可以通过它访问那里的内网。' },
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
