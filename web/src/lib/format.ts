const clock = new Intl.DateTimeFormat('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' })

/** 月-日 时:分:秒;空值或 Go 的零值时间(0001-01-01)返回空字符串。 */
export function formatClock(value?: string): string {
  if (!value || value.startsWith('0001-')) return ''
  const d = new Date(value)
  return Number.isNaN(d.valueOf()) ? '' : clock.format(d)
}

/** 运行时长:3 天 2 小时 5 分 / 4 分 20 秒。 */
export function formatUptime(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return '—'
  const total = Math.floor(seconds)
  const days = Math.floor(total / 86400)
  const hours = Math.floor((total % 86400) / 3600)
  const minutes = Math.floor((total % 3600) / 60)
  if (days) return `${days} 天 ${hours} 小时 ${minutes} 分`
  if (hours) return `${hours} 小时 ${minutes} 分`
  if (minutes) return `${minutes} 分 ${total % 60} 秒`
  return `${total} 秒`
}
