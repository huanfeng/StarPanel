import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { toast } from 'sonner'
import { Badge, Button, Card, Textarea } from '@star/ui'
import { EmptyState } from '../../components/common'
import { api } from '../../lib/api'

// 全局 STUN 服务器列表:每个协议一个文本框,一行一个,从上到下优先。
// 与内置默认列表相同(或留空)时保存为空,继续跟随内置默认值。

type Proto = 'tcp' | 'udp'
interface StunSnapshot {
  tcp_servers: string[] | null
  udp_servers: string[] | null
  builtin_tcp_servers: string[]
  builtin_udp_servers: string[]
  effective_tcp_servers: string[]
  effective_udp_servers: string[]
}

const PROTOS: Proto[] = ['tcp', 'udp']
const HELP: Record<Proto, string> = {
  tcp: '支持 TCP 的公共服务器很少,默认列表都用 80 端口,避开运营商对 3478 端口的封锁。',
  udp: 'UDP 服务器较多,保留几个稳定的即可;国内服务器延迟更低。',
}
const lines = (text: string) =>
  text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
const same = (a: string[], b: string[]) => a.length === b.length && a.every((x, i) => x === b[i])
const validEndpoint = (raw: string) => {
  const m = /^(\[[^\]\s]+\]|[^/\s:]+):(\d+)$/.exec(raw)
  return !!m && Number(m[2]) >= 1 && Number(m[2]) <= 65535
}

export function StunSettings() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['stun'], queryFn: () => api<StunSnapshot>('/api/stun'), refetchOnWindowFocus: false })
  const [text, setText] = useState<Record<Proto, string>>({ tcp: '', udp: '' })
  const snap = q.data
  useEffect(() => {
    if (snap) setText({ tcp: snap.effective_tcp_servers.join('\n'), udp: snap.effective_udp_servers.join('\n') })
  }, [snap])

  const builtin = (p: Proto) => snap?.[`builtin_${p}_servers`] ?? []
  // 文本框为空也视为默认列表:保存后后端同样回落到内置默认值
  const draft = (p: Proto) => {
    const list = lines(text[p])
    return list.length === 0 || same(list, builtin(p)) ? [] : list
  }
  const dirty = !!snap && PROTOS.some((p) => !same(draft(p), snap[`${p}_servers`] ?? []))

  const save = useMutation({
    mutationFn: () => api<StunSnapshot>('/api/stun', { method: 'PUT', body: { tcp_servers: draft('tcp'), udp_servers: draft('udp') } }),
    onSuccess: (data) => {
      qc.setQueryData(['stun'], data)
      toast.success('已保存 STUN 服务器设置')
    },
    onError: (e: Error) => toast.error(e.message),
  })
  const fetchList = useMutation({
    mutationFn: (p: Proto) => api<{ servers: string[] }>(`/api/stun/${p}/fetch`, { method: 'POST', timeout: 30000 }),
    onSuccess: (data, p) => {
      setText((t) => ({ ...t, [p]: (data.servers ?? []).join('\n') }))
      toast.success(`已导入 ${data.servers?.length ?? 0} 个 ${p.toUpperCase()} 服务器,确认后点「保存设置」`)
    },
    onError: (e: Error) => toast.error(e.message),
  })

  function submit() {
    for (const p of PROTOS) {
      const bad = text[p].split(/\r?\n/).findIndex((l) => l.trim() && !validEndpoint(l.trim()))
      if (bad >= 0) return toast.error(`${p.toUpperCase()} 服务器第 ${bad + 1} 行需要有效的「主机:端口」`)
    }
    save.mutate()
  }

  if (!snap) {
    return (
      <Card>
        <EmptyState
          title={q.isError ? '读取 STUN 设置失败' : '正在读取…'}
          desc={q.error?.message}
          action={q.isError ? <Button onClick={() => void q.refetch()}>重新加载</Button> : undefined}
        />
      </Card>
    )
  }
  const pending = save.isPending || fetchList.isPending
  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-muted">每行一个「主机:端口」,从上到下依次尝试,所有穿透规则共用;单条规则也可以在高级选项里单独指定。</p>
        <Button variant="primary" onClick={submit} disabled={!dirty || fetchList.isPending} loading={save.isPending}>
          保存设置
        </Button>
      </div>
      <div className="grid gap-4 md:grid-cols-2">
        {PROTOS.map((p) => {
          const custom = draft(p).length > 0
          return (
            <Card key={p} className="grid content-start gap-3 p-4">
              <div className="flex items-center justify-between gap-2">
                <h2 className="font-semibold" id={`stun-${p}`}>
                  {p.toUpperCase()} STUN 服务器
                </h2>
                <Badge tone={custom ? 'accent' : 'neutral'}>{custom ? `自定义 · ${lines(text[p]).length} 个` : `默认列表 · ${builtin(p).length} 个`}</Badge>
              </div>
              <Textarea
                aria-labelledby={`stun-${p}`}
                rows={10}
                spellCheck={false}
                placeholder="stun.example.com:3478"
                className="font-mono text-[13px]"
                value={text[p]}
                onChange={(e) => setText((t) => ({ ...t, [p]: e.target.value }))}
              />
              <p className="text-xs leading-relaxed text-muted">{HELP[p]}</p>
              <div className="flex flex-wrap gap-2">
                <Button
                  size="sm"
                  disabled={pending || same(lines(text[p]), builtin(p))}
                  onClick={() => {
                    setText((t) => ({ ...t, [p]: builtin(p).join('\n') }))
                    toast.success(`已填入 ${p.toUpperCase()} 默认列表,保存后生效`)
                  }}
                >
                  恢复默认
                </Button>
                <Button size="sm" disabled={pending} loading={fetchList.isPending && fetchList.variables === p} onClick={() => fetchList.mutate(p)}>
                  从在线列表导入
                </Button>
              </div>
            </Card>
          )
        })}
      </div>
    </div>
  )
}
