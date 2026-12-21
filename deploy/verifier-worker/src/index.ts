// StarPanel 公网验证服务的 Cloudflare Worker 版本（只支持 TCP）。
//
// 协议与 `starpanel verify` 的 POST /verify/reachability 相同：
//   请求  Authorization: Bearer <NAT_TRAVERSE_KEY>
//         {"protocol":"tcp","endpoint":"203.0.113.7:41401"}
//   成功  200 {"event":"tcp_endpoint_verified","transport":"tcp","address":"203.0.113.7","port":41401,"checked_at":"…"}
//
// Worker 从 Cloudflare 的网络向映射地址发起 TCP 握手，握手成功即说明外部客户端能连进来。
// 防滥用：只探测发请求者自己的公网 IP（取 CF-Connecting-IP，由 Cloudflare 写入、客户端无法伪造），
// 所以它不能被拿来扫描别人的端口。UDP 需要和 StarPanel 做认证往返，Worker 不支持 UDP，返回 501。
import { connect } from 'cloudflare:sockets'

interface Env {
  /** 与 StarPanel 的 NAT_TRAVERSE_KEY 相同，至少 32 字节；用 `wrangler secret put VERIFY_KEY` 设置 */
  VERIFY_KEY: string
}

const CONNECT_TIMEOUT_MS = 4000
const MAX_BODY = 1024

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url)
    if (url.pathname === '/' || url.pathname === '/health') {
      return text(200, 'StarPanel verifier (TCP)')
    }
    if (request.method !== 'POST' || url.pathname !== '/verify/reachability') {
      return text(404, 'not found')
    }
    if (!env.VERIFY_KEY || env.VERIFY_KEY.length < 32) {
      return text(500, 'VERIFY_KEY is not configured')
    }
    if (!(await authorized(request.headers.get('Authorization') ?? '', env.VERIFY_KEY))) {
      return text(401, 'unauthorized')
    }
    const raw = await request.text()
    if (raw.length > MAX_BODY) return text(400, 'invalid endpoint')
    let body: { protocol?: unknown; endpoint?: unknown }
    try {
      body = JSON.parse(raw)
    } catch {
      return text(400, 'invalid endpoint')
    }
    const keys = Object.keys(body ?? {})
    if (keys.some((k) => k !== 'protocol' && k !== 'endpoint')) return text(400, 'invalid endpoint')
    const target = parseEndpoint(body.endpoint)
    if (!target || (body.protocol !== 'tcp' && body.protocol !== 'udp')) return text(400, 'invalid endpoint')
    if (body.protocol === 'udp') return text(501, 'this verifier only supports TCP')

    const from = request.headers.get('CF-Connecting-IP') ?? ''
    if (from !== target.address) {
      return text(400, 'probe requires the same direct public source address')
    }
    try {
      await probeTCP(target.address, target.port)
    } catch {
      return text(502, 'endpoint verification failed')
    }
    return new Response(
      JSON.stringify({
        event: 'tcp_endpoint_verified',
        transport: 'tcp',
        address: target.address,
        port: target.port,
        checked_at: new Date().toISOString(),
      }),
      { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } },
    )
  },
} satisfies ExportedHandler<Env>

function text(status: number, message: string): Response {
  return new Response(message + '\n', { status, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' } })
}

// 比较摘要而不是原文，比较时间与令牌内容无关。
async function authorized(header: string, key: string): Promise<boolean> {
  const enc = new TextEncoder()
  const [got, want] = await Promise.all([crypto.subtle.digest('SHA-256', enc.encode(header)), crypto.subtle.digest('SHA-256', enc.encode('Bearer ' + key))])
  return crypto.subtle.timingSafeEqual(got, want)
}

// 只接受可公开路由的 IPv4:端口（与 StarPanel 的校验一致）。
function parseEndpoint(value: unknown): { address: string; port: number } | null {
  if (typeof value !== 'string') return null
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3}):(\d{1,5})$/.exec(value)
  if (!m) return null
  const o = m.slice(1, 5).map(Number)
  const port = Number(m[5])
  if (o.some((x, i) => x > 255 || String(x) !== m[i + 1]) || port < 1 || port > 65535 || port === 25) return null
  const [a, b] = o
  const private_ =
    a === 0 ||
    a === 10 ||
    a === 127 ||
    a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0) ||
    (a === 198 && (b === 18 || b === 19))
  if (private_) return null
  return { address: o.join('.'), port }
}

async function probeTCP(hostname: string, port: number): Promise<void> {
  const socket = connect({ hostname, port })
  let timer: number | null = null
  try {
    await Promise.race([
      socket.opened,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('timeout')), CONNECT_TIMEOUT_MS)
      }),
    ])
  } finally {
    if (timer !== null) clearTimeout(timer)
    socket.close().catch(() => {})
  }
}
