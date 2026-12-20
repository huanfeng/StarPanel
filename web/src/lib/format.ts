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

const dateTime = new Intl.DateTimeFormat('zh-CN', {
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hourCycle: 'h23',
})

/** 年-月-日 时:分:秒,用于悬停提示里的完整时间;空值返回空字符串。 */
export function formatDateTime(value?: string): string {
  if (!value || value.startsWith('0001-')) return ''
  const d = new Date(value)
  return Number.isNaN(d.valueOf()) ? '' : dateTime.format(d)
}

/** 距今多久:刚刚 / 5 分钟前 / 3 小时前 / 2 天前。 */
export function formatAgo(value?: string, now = Date.now()): string {
  if (!value || value.startsWith('0001-')) return ''
  const t = new Date(value).valueOf()
  if (Number.isNaN(t)) return ''
  const s = Math.max(0, Math.round((now - t) / 1000))
  if (s < 60) return '刚刚'
  if (s < 3600) return `${Math.floor(s / 60)} 分钟前`
  if (s < 86400) return `${Math.floor(s / 3600)} 小时前`
  return `${Math.floor(s / 86400)} 天前`
}
