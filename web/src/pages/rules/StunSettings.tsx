import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { toast } from 'sonner'
import { Badge, Button, Card, Field, Input, Textarea } from '@star/ui'
import { EmptyState } from '../../components/common'
import { ProxySelect } from '../../components/ProxySelect'
import { api } from '../../lib/api'

// 全局 STUN 服务器列表:每个协议一个文本框,一行一个,从上到下优先。
// 与内置默认列表相同(或留空)时保存为空,继续跟随内置默认值。在线列表地址同理。

type Proto = 'tcp' | 'udp'
interface StunSnapshot {
  tcp_servers: string[] | null
  udp_servers: string[] | null
  builtin_tcp_servers: string[]
  builtin_udp_servers: string[]
  effective_tcp_servers: string[]
  effective_udp_servers: string[]
  tcp_feed_url?: string
  udp_feed_url?: string
  feed_proxy?: string
  default_tcp_feed_url: string
  default_udp_feed_url: string
}

const PROTOS: Proto[] = ['tcp', 'udp']
const HELP: Record<Proto, string> = {
  tcp: '支持 TCP 的公共服务器很少。按顺序逐个尝试(每个最多等 3 秒),延迟低的国内服务器应放在最前;默认列表以国内实测可用的服务器开头,境外服务器作备份。',
  udp: '按列表顺序采用结果,国内服务器放在前面延迟更低。默认列表是国内实测可用的一组;从在线列表导入的多为境外服务器,延迟较高且部分不稳定。',
}
const lines = (text: string) =>
  text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
const same = (a: string[], b: string[]) => a.length === b.length && a.every((x, i) => x === b[i])
const validFeed = (raw: string) => {
  try {
    const u = new URL(raw)
    return (u.protocol === 'http:' || u.protocol === 'https:') && !!u.host
  } catch {
    return false
  }
}
const validEndpoint = (raw: string) => {
  const m = /^(\[[^\]\s]+\]|[^/\s:]+):(\d+)$/.exec(raw)
  return !!m && Number(m[2]) >= 1 && Number(m[2]) <= 65535
}

export function StunSettings() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['stun'], queryFn: () => api<StunSnapshot>('/api/stun'), refetchOnWindowFocus: false })
  const [text, setText] = useState<Record<Proto, string>>({ tcp: '', udp: '' })
  const [feed, setFeed] = useState<Record<Proto, string>>({ tcp: '', udp: '' })
  const [proxy, setProxy] = useState('')
  const snap = q.data
  useEffect(() => {
    if (!snap) return
    setText({ tcp: snap.effective_tcp_servers.join('\n'), udp: snap.effective_udp_servers.join('\n') })
    setFeed({ tcp: snap.tcp_feed_url ?? '', udp: snap.udp_feed_url ?? '' })
    setProxy(snap.feed_proxy ?? '')
  }, [snap])

  const builtin = (p: Proto) => snap?.[`builtin_${p}_servers`] ?? []
  // 文本框为空也视为默认列表:保存后后端同样回落到内置默认值
  const draft = (p: Proto) => {
    const list = lines(text[p])
    return list.length === 0 || same(list, builtin(p)) ? [] : list
  }
  // 在线列表地址:留空或等于默认地址都保存为空串
  const feedDraft = (p: Proto) => {
    const v = feed[p].trim()
    return v === snap?.[`default_${p}_feed_url`] ? '' : v
  }
  const dirty =
    !!snap &&
    (proxy !== (snap.feed_proxy ?? '') || PROTOS.some((p) => !same(draft(p), snap[`${p}_servers`] ?? []) || feedDraft(p) !== (snap[`${p}_feed_url`] ?? '')))

  const save = useMutation({
    mutationFn: () =>
      api<StunSnapshot>('/api/stun', {
        method: 'PUT',
        body: { tcp_servers: draft('tcp'), udp_servers: draft('udp'), tcp_feed_url: feedDraft('tcp'), udp_feed_url: feedDraft('udp'), feed_proxy: proxy },
      }),
    onSuccess: (data) => {
      qc.setQueryData(['stun'], data)
      toast.success('已保存 STUN 服务器设置')
    },
    onError: (e: Error) => toast.error(e.message),
  })
  const fetchList = useMutation({
    // 带上页面上的地址和代理(可以尚未保存),先试导入再决定是否保存
    mutationFn: (p: Proto) => api<{ servers: string[] }>(`/api/stun/${p}/fetch`, { method: 'POST', body: { url: feedDraft(p), proxy }, timeout: 30000 }),
    onSuccess: (data, p) => {
      setText((t) => ({ ...t, [p]: (data.servers ?? []).join('\n') }))
      toast.success(`已导入 ${data.servers?.length ?? 0} 个 ${p.toUpperCase()} 服务器,确认后点「保存设置」`)
    },
    onError: (e: Error) => toast.error(e.message),
  })

  function submit() {
    for (const p of PROTOS) {
      if (feedDraft(p) && !validFeed(feedDraft(p))) return toast.error(`${p.toUpperCase()} 在线列表地址须为 http:// 或 https:// 开头的有效 URL`)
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
              <Field
                label="在线列表地址"
                hint="留空使用默认地址。访问 GitHub 不稳定时可以换成镜像或自建的文本列表,每行一个「主机:端口」。"
                error={feedDraft(p) && !validFeed(feedDraft(p)) ? '须为 http:// 或 https:// 开头的有效 URL' : undefined}
              >
                <Input
                  value={feed[p]}
                  onChange={(e) => setFeed((f) => ({ ...f, [p]: e.target.value }))}
                  placeholder={snap[`default_${p}_feed_url`]}
                  spellCheck={false}
                  autoComplete="off"
                  className="font-mono text-[13px]"
                />
              </Field>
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
                <Button
                  size="sm"
                  disabled={pending || (!!feedDraft(p) && !validFeed(feedDraft(p)))}
                  loading={fetchList.isPending && fetchList.variables === p}
                  onClick={() => fetchList.mutate(p)}
                >
                  从在线列表导入
                </Button>
              </div>
            </Card>
          )
        })}
      </div>
      <Card className="p-4">
        <ProxySelect value={proxy} onChange={setProxy} disabled={pending} />
      </Card>
    </div>
  )
}
