// 与 StarPanel 后端通信。
//
// 后端有两种 CSRF token:
//   - 应用级:各功能的列表接口(/api/features、/api/rules…)在返回里带 csrf,所有业务写操作用它;
//     服务重启后会变化,写操作被拒时自动重新获取并重试一次。
//   - 会话级:/api/session 返回,修改账号(/api/account)与退出登录用它。
// 写操作都放在请求头 X-CSRF-Token 里。

export class ApiError extends Error {
  status: number
  data: unknown
  constructor(message: string, status: number, data?: unknown) {
    super(message)
    this.status = status
    this.data = data
  }
}

let appToken = ''
let sessionToken = ''
let onUnauthorized: () => void = () => {}

/** 登录失效(401)时的处理,由 App 注册为跳转到登录页。 */
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn
}

const SESSION_PATHS = new Set(['/api/session', '/api/account'])

function remember(path: string, data: unknown) {
  const csrf = (data as { csrf?: unknown } | null)?.csrf
  if (typeof csrf !== 'string' || !csrf) return
  if (SESSION_PATHS.has(path)) sessionToken = csrf
  else appToken = csrf
}

async function readBody(res: Response): Promise<unknown> {
  const text = await res.text()
  if (!text) return null
  try {
    return JSON.parse(text)
  } catch {
    return text
  }
}

function errorMessage(data: unknown, status: number): string {
  const msg = (data as { error?: unknown } | null)?.error
  if (typeof msg === 'string' && msg) return msg
  if (status === 401) return '登录已失效,请重新登录'
  if (status === 403) return '请求校验失败,请刷新页面'
  return `请求失败(${status})`
}

type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'

export interface ApiOptions {
  method?: Method
  body?: unknown
  /** 超时毫秒数,默认 15 秒 */
  timeout?: number
}

async function ensureAppToken() {
  if (!appToken) await api('/api/features')
}

/** 发送请求并解析 JSON;非 2xx 抛出 ApiError(401 同时触发跳转登录页)。 */
export async function api<T = unknown>(path: string, { method = 'GET', body, timeout = 15000 }: ApiOptions = {}, retried = false): Promise<T> {
  const write = method !== 'GET'
  const session = SESSION_PATHS.has(path)
  if (write) {
    if (session && !sessionToken) await api('/api/session')
    if (!session) await ensureAppToken()
  }
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (write) headers['X-CSRF-Token'] = session ? sessionToken : appToken
  const res = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    cache: 'no-store',
    credentials: 'same-origin',
    signal: AbortSignal.timeout(timeout),
  })
  const data = await readBody(res)
  if (res.status === 401) {
    onUnauthorized()
    throw new ApiError(errorMessage(data, 401), 401, data)
  }
  if (res.status === 403 && write && !retried) {
    // token 过期(服务重启或会话轮换):重新获取后重试一次
    if (session) sessionToken = ''
    else appToken = ''
    return api<T>(path, { method, body, timeout }, true)
  }
  if (!res.ok) throw new ApiError(errorMessage(data, res.status), res.status, data)
  remember(path, data)
  return data as T
}

/** 以原始内容上传文件;大文件上传较慢,超时放宽到 10 分钟。 */
export async function uploadFile(path: string, file: Blob, retried = false): Promise<void> {
  await ensureAppToken()
  const res = await fetch(path, {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/octet-stream', 'X-CSRF-Token': appToken },
    body: file,
    credentials: 'same-origin',
    signal: AbortSignal.timeout(600000),
  })
  const data = await readBody(res)
  if (res.status === 401) onUnauthorized()
  if (res.status === 403 && !retried) {
    appToken = ''
    return uploadFile(path, file, true)
  }
  if (!res.ok) throw new ApiError(errorMessage(data, res.status), res.status, data)
}

// ───── 登录 / 退出(表单提交,后端按 Accept 返回 JSON)─────

export interface SessionInfo {
  csrf: string
  username: string
  version: string
}

async function postForm(path: string, fields: Record<string, string>) {
  const res = await fetch(path, {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(fields).toString(),
    credentials: 'same-origin',
    cache: 'no-store',
  })
  const data = await readBody(res)
  if (!res.ok) throw new ApiError(errorMessage(data, res.status), res.status, data)
  return data
}

export async function login(username: string, password: string, rememberMe: boolean) {
  const { csrf } = await api<{ csrf: string }>('/api/login')
  try {
    await postForm('/login', { csrf, username, password, ...(rememberMe ? { remember: '1' } : {}) })
  } finally {
    appToken = ''
    sessionToken = ''
  }
}

export async function logout() {
  if (!sessionToken) await api('/api/session')
  await postForm('/logout', { csrf: sessionToken })
  appToken = ''
  sessionToken = ''
}
