import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { Badge, Tooltip } from '@star/ui'
import { HintLines, type LogEvent } from '../../components/common'
import { api } from '../../lib/api'
import { formatClock } from '../../lib/format'
import { webhookView, type RuleEntry, type WebhookFields } from '../../lib/rules'

/**
 * 列表里的 Webhook 状态徽标。徽标本身始终可见(触屏没有悬停);悬停显示送达详情和最近几条 Webhook 日志
 * (日志在悬停时才读取),点击打开规则详情。
 */
export function WebhookBadge({ entry, global, onOpen }: { entry: RuleEntry; global: WebhookFields; onOpen: () => void }) {
  const [open, setOpen] = useState(false)
  const view = webhookView(entry, global)
  const id = entry.rule.id
  const logs = useQuery({
    queryKey: ['rule-logs', id],
    queryFn: () => api<{ events: LogEvent[] }>(`/api/rules/${encodeURIComponent(id)}/logs`),
    enabled: open && !!view?.lines.length,
    staleTime: 5000,
  })
  if (!view) return null
  const recent = (logs.data?.events ?? [])
    .filter((e) => e.kind === 'webhook')
    .slice(-3)
    .reverse()
  const content = (
    <HintLines title={`Webhook ${view.label}`} lines={view.lines}>
      <div>{view.summary}</div>
      {view.lines.length > 0 && (
        <div className="mt-1 grid gap-0.5 border-t border-current/20 pt-1">
          <div className="opacity-60">最近 Webhook 日志</div>
          {logs.isLoading ? (
            <div className="opacity-60">读取中…</div>
          ) : recent.length ? (
            recent.map((e, i) => (
              <div key={i} className="break-all">
                <span className="opacity-60">{formatClock(e.at ?? e.time)}</span> {e.message}
              </div>
            ))
          ) : (
            <div className="opacity-60">暂无</div>
          )}
        </div>
      )}
    </HintLines>
  )
  return (
    <Tooltip content={content} onOpenChange={setOpen} side="bottom" align="start">
      <button type="button" onClick={onOpen} className="inline-flex max-w-full items-center" aria-label={`Webhook ${view.label},查看详情`}>
        <Badge tone={view.tone} className="gap-1 whitespace-nowrap">
          <span className="size-1.5 rounded-full bg-current" aria-hidden />
          Webhook {view.label}
        </Badge>
      </button>
    </Tooltip>
  )
}
