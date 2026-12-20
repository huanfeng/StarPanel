import { useMutation, useQuery } from '@tanstack/react-query'
import { CircleAlert, CircleCheck } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Button, Field, Input } from '@star/ui'
import { api } from '../../lib/api'
import type { RulesData } from '../../lib/rules'
import { Mono, Panel, Picks, Placeholder, RunStatus, duration, shortTime, uniq } from './shared'

interface ConnectResult {
  kind: 'tcp' | 'http'
  target: string
  remote?: string
  ms: number
  status?: number
  status_text?: string
  location?: string
  server?: string
  tls?: string
  error?: string
  at: number
}
interface ProxyList {
  sites: { site: { name: string; upstream: string } }[]
  disabled?: boolean
}

const HISTORY = 12

export function ConnectTab() {
  const [target, setTarget] = useState('')
  const [history, setHistory] = useState<ConnectResult[]>([])
  // 快捷选择:规则的转发目标、反代站点的上游(功能关闭时接口返回空列表)
  const rules = useQuery({ queryKey: ['rules'], queryFn: () => api<RulesData>('/api/rules') })
  const proxy = useQuery({ queryKey: ['proxy'], queryFn: () => api<ProxyList>('/api/proxy') })
  const picks = uniq(
    [
      ...(rules.data?.rules ?? [])
        .filter((e) => e.rule.target && e.rule.protocol === 'tcp')
        .map((e) => ({ value: e.rule.target, label: `${e.rule.name} → ${e.rule.target}` })),
      ...(proxy.data?.sites ?? []).filter((s) => s.site.upstream).map((s) => ({ value: s.site.upstream, label: `${s.site.name} → ${s.site.upstream}` })),
    ],
    (p) => p.value,
  )
  const test = useMutation({
    mutationFn: (t: string) => api<Omit<ConnectResult, 'at'>>('/api/diagnostics/connect', { method: 'POST', body: { target: t }, timeout: 30000 }),
    onSuccess: (r) => setHistory((h) => [{ ...r, at: Date.now() }, ...h].slice(0, HISTORY)),
    onError: (e: Error) => toast.error(e.message),
  })
  const last = history[0]

  function submit(e: FormEvent) {
    e.preventDefault()
    if (target.trim()) test.mutate(target.trim())
  }

  return (
    <Panel
      title="连通性测试"
      desc="从 StarPanel 所在主机连接指定地址:host:port 测试 TCP 连接,http(s):// 地址发送一次 GET 请求(不跟随跳转)。用于排查转发目标、反代上游是否可达。"
    >
      <form onSubmit={submit} className="flex flex-wrap items-end gap-2">
        <Field label="目标地址" className="min-w-0 flex-1 basis-72">
          <Input
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="192.168.1.10:8080 或 http://192.168.1.10:8080/"
            spellCheck={false}
            autoComplete="off"
            maxLength={2048}
            className="font-mono text-[13px]"
          />
        </Field>
        <div className="flex min-h-9 items-center gap-3">
          <Button type="submit" variant="primary" disabled={!target.trim()} loading={test.isPending}>
            测试连接
          </Button>
          <RunStatus
            running={test.isPending}
            runningText="连接中…"
            at={last?.at}
            ms={last?.ms}
            error={last?.error ? '上次测试失败' : undefined}
            idle="尚未测试"
          />
        </div>
      </form>
      <Picks
        label="已有配置:"
        items={picks}
        onPick={(v) => {
          setTarget(v)
          test.mutate(v)
        }}
      />
      {history.length === 0 ? (
        <Placeholder>测试结果会按时间列在这里,最新在前。</Placeholder>
      ) : (
        <ul className="divide-y divide-border overflow-hidden rounded-xl border border-border">
          {history.map((r, i) => (
            <li key={`${r.at}-${i}`} className="grid gap-1 px-4 py-3 text-sm">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                {r.error ? <CircleAlert className="size-4 shrink-0 text-danger" /> : <CircleCheck className="size-4 shrink-0 text-success" />}
                <Mono className="min-w-0 flex-1">{r.target}</Mono>
                <span className="text-xs text-muted">
                  {shortTime(r.at)} · {duration(r.ms)}
                </span>
              </div>
              <p className={r.error ? 'break-words text-danger' : 'text-muted'}>{describe(r)}</p>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  )
}

function describe(r: ConnectResult) {
  if (r.error) return r.error
  const via = r.remote ? `(${r.remote})` : ''
  if (r.kind === 'tcp') return `TCP 连接成功${via}`
  const parts = [`HTTP ${r.status} ${r.status_text ?? ''}`.trim() + via]
  if (r.location) parts.push(`跳转到 ${r.location}`)
  if (r.tls) parts.push(r.tls)
  if (r.server) parts.push(`Server: ${r.server}`)
  return parts.join(' · ')
}
