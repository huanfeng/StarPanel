// 下载代理(GET /api/proxies)。各功能只保存代理 ID,空串表示默认网络。

export interface OutboundProxy {
  id: string
  name: string
  scheme: string
  address: string
  username: string
  password_set: boolean
}

export const SCHEMES = [
  { value: 'http', label: 'HTTP' },
  { value: 'https', label: 'HTTPS' },
  { value: 'socks5', label: 'SOCKS5' },
  { value: 'socks5h', label: 'SOCKS5(由代理解析域名)' },
]
export const schemeLabel = (scheme: string) => (scheme.startsWith('socks5') ? 'SOCKS5' : scheme.toUpperCase())

// 下拉框的选项值不能为空串,用占位值表示默认网络
export const DEFAULT_NETWORK = 'default'

/** 代理下拉选项。selected 指向已删除的代理时补一项,让用户看到需要重新选择。 */
export function proxyOptions(proxies: OutboundProxy[] | undefined, selected: string) {
  const options = [
    { value: DEFAULT_NETWORK, label: '不使用代理' },
    ...(proxies ?? []).map((p) => ({ value: p.id, label: `${p.name}(${schemeLabel(p.scheme)})` })),
  ]
  if (selected && !options.some((o) => o.value === selected)) options.push({ value: selected, label: proxies ? '所选代理已删除' : '正在读取…' })
  return options
}

/** 保存或测试时提交的内容:没有重新填写密码时不带 password,后端沿用已保存的密码。 */
export function proxyPayload(d: { name: string; scheme: string; address: string; username: string; password: string }, passwordSet: boolean) {
  const { password, ...rest } = d
  return { ...rest, ...(password || !passwordSet ? { password } : {}) }
}
