import { useMutation, useQuery } from '@tanstack/react-query'
import { useState, type FormEvent, type ReactNode } from 'react'
import { toast } from 'sonner'
import { Badge, Button, Field, Input } from '@star/ui'
import { api } from '../../lib/api'
import type { DDNSData } from '../../lib/ddns'
import { PUBLIC_IP_KEY, type PublicIP } from './PublicTab'
import { Facts, Mono, Panel, Picks, Placeholder, RunStatus, dateText, duration, uniq } from './shared'

interface DnsAnswer {
  resolver: string
  label: string
  ipv4: string[]
  ipv6: string[]
  cname?: string
  ms: number
  error?: string
}
interface DnsResult {
  name: string
  answers: DnsAnswer[]
  at: number
}
interface CertInfo {
  subject: string
  issuer: string
  not_before: string
  not_after: string
  dns_names?: string[]
}
interface TlsResult {
  address: string
  remote?: string
  version?: string
  ms: number
  chain: CertInfo[]
  days_left: number
  trusted: boolean
  verify_error?: string
  error?: string
  at: number
}

/** 已配置的域名:DDNS 任务、反代站点、ACME 证书(通配符去掉 *. 前缀)。 */
function useKnownDomains() {
  const ddns = useQuery({ queryKey: ['ddns'], queryFn: () => api<DDNSData>('/api/ddns') })
  const proxy = useQuery({ queryKey: ['proxy'], queryFn: () => api<{ sites: { site: { hosts: string[] } }[] }>('/api/proxy') })
  const acme = useQuery({ queryKey: ['acme'], queryFn: () => api<{ certs: { cert: { domains: string[] } }[] }>('/api/acme') })
  const ddnsDomains = (ddns.data?.tasks ?? []).flatMap((t) => t.task.domains ?? [])
  const webDomains = [...(proxy.data?.sites ?? []).flatMap((s) => s.site.hosts ?? []), ...(acme.data?.certs ?? []).flatMap((c) => c.cert.domains ?? [])]
  const clean = (list: string[]) =>
    uniq(
      list.map((d) => d.replace(/^\*\./, '')),
      (d) => d,
    )
      .slice(0, 12)
      .map((value) => ({ value }))
  return { dns: clean([...ddnsDomains, ...webDomains]), web: clean(webDomains) }
}

export function DnsTab() {
  const known = useKnownDomains()
  return (
    <div className="grid gap-4">
      <DnsPanel picks={known.dns} />
      <TlsPanel picks={known.web} />
    </div>
  )
}

function DnsPanel({ picks }: { picks: { value: string }[] }) {
  const [name, setName] = useState('')
  const [result, setResult] = useState<DnsResult | null>(null)
  const ip = useQuery<PublicIP | null>({ queryKey: PUBLIC_IP_KEY, queryFn: () => null, staleTime: Infinity, enabled: false })
  const run = useMutation({
    mutationFn: (n: string) => api<Omit<DnsResult, 'at'>>('/api/diagnostics/dns', { method: 'POST', body: { target: n }, timeout: 30000 }),
    onSuccess: (r) => setResult({ ...r, at: Date.now() }),
    onError: (e: Error) => toast.error(e.message),
  })
  const go = (n: string) => n.trim() && run.mutate(n.trim())
  const submit = (e: FormEvent) => {
    e.preventDefault()
    go(name)
  }
  const publicIPs = [ip.data?.ipv4.address, ip.data?.ipv6.address].filter(Boolean) as string[]
  const failed = result && result.answers.every((a) => a.error)

  return (
    <Panel title="DNS 解析" desc="同时用系统 DNS 和几个公共 DNS 解析域名,对比各家结果。DDNS 更新后各家 DNS 缓存过期前可能仍返回旧地址。">
      <form onSubmit={submit} className="flex flex-wrap items-end gap-2">
        <Field label="域名" className="min-w-0 flex-1 basis-64">
          <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="home.example.com" spellCheck={false} autoComplete="off" maxLength={253} />
        </Field>
        <div className="flex min-h-9 items-center gap-3">
          <Button type="submit" variant="primary" disabled={!name.trim()} loading={run.isPending}>
            解析
          </Button>
          <RunStatus running={run.isPending} runningText="解析中…" at={result?.at} error={failed ? '所有 DNS 均解析失败' : undefined} idle="尚未解析" />
        </div>
      </form>
      <Picks
        label="已配置的域名:"
        items={picks}
        onPick={(v) => {
          setName(v)
          go(v)
        }}
      />
      {publicIPs.length > 0 ? (
        <p className="text-xs text-muted">对比本机公网地址 {publicIPs.join('、')}(来自「公网与 NAT」的检测)。</p>
      ) : (
        <p className="text-xs text-muted">先在「公网与 NAT」检测公网地址,这里会标出解析结果是否与本机一致。</p>
      )}
      {result ? (
        <div className="overflow-hidden rounded-xl border border-border">
          <p className="bg-surface-2 px-4 py-2 text-sm font-medium">
            <Mono>{result.name}</Mono>
          </p>
          <ul className="divide-y divide-border">
            {result.answers.map((a) => {
              const all = [...a.ipv4, ...a.ipv6]
              // 每个 DNS 只给一个结论:有任一地址等于本机公网地址即「指向本机」
              const pointsHere = all.some((x) => publicIPs.includes(x))
              return (
                <li key={a.label} className="grid gap-1 px-4 py-2.5 text-sm sm:grid-cols-[9rem_1fr]">
                  <span>
                    {a.label}
                    <span className="ml-1.5 text-xs text-muted">{duration(a.ms)}</span>
                  </span>
                  <span className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
                    {all.map((addr) => (
                      <Mono key={addr} className={publicIPs.includes(addr) ? 'text-success' : undefined}>
                        {addr}
                      </Mono>
                    ))}
                    {publicIPs.length > 0 && all.length > 0 && (
                      <Badge tone={pointsHere ? 'success' : 'neutral'}>{pointsHere ? '指向本机' : '未指向本机'}</Badge>
                    )}
                    {a.cname && <span className="text-xs text-muted">CNAME {a.cname}</span>}
                    {a.error && <span className="break-words text-danger">{a.error}</span>}
                  </span>
                </li>
              )
            })}
          </ul>
        </div>
      ) : (
        <Placeholder>输入域名或点选已配置的域名开始解析。</Placeholder>
      )}
    </Panel>
  )
}

function TlsPanel({ picks }: { picks: { value: string }[] }) {
  const [host, setHost] = useState('')
  const [result, setResult] = useState<TlsResult | null>(null)
  const run = useMutation({
    mutationFn: (h: string) => api<Omit<TlsResult, 'at'>>('/api/diagnostics/tls', { method: 'POST', body: { target: h }, timeout: 30000 }),
    onSuccess: (r) => setResult({ ...r, at: Date.now() }),
    onError: (e: Error) => toast.error(e.message),
  })
  const go = (h: string) => h.trim() && run.mutate(h.trim())
  const submit = (e: FormEvent) => {
    e.preventDefault()
    go(host)
  }
  const leaf = result?.chain[0]
  let verdict: ReactNode = null
  if (result?.error) verdict = <p className="rounded-xl bg-danger-soft px-4 py-2.5 text-sm text-danger">连接失败:{result.error}</p>
  else if (result && !result.trusted)
    verdict = <p className="rounded-xl bg-warning-soft px-4 py-2.5 text-sm text-warning">浏览器会提示不安全:{result.verify_error}</p>
  else if (result && result.days_left <= 14)
    verdict = <p className="rounded-xl bg-warning-soft px-4 py-2.5 text-sm text-warning">证书受信任,但 {result.days_left} 天后到期,请确认自动续期正常。</p>
  else if (result) verdict = <p className="rounded-xl bg-success-soft px-4 py-2.5 text-sm text-success">证书受信任,域名匹配,{result.days_left} 天后到期。</p>

  return (
    <Panel title="HTTPS 证书" desc="连接域名的 HTTPS 端口(默认 443),查看服务器实际返回的证书:是否受信任、是否包含该域名、还有多久到期。">
      <form onSubmit={submit} className="flex flex-wrap items-end gap-2">
        <Field label="域名(可带端口)" className="min-w-0 flex-1 basis-64">
          <Input
            value={host}
            onChange={(e) => setHost(e.target.value)}
            placeholder="home.example.com 或 home.example.com:8443"
            spellCheck={false}
            autoComplete="off"
            maxLength={260}
          />
        </Field>
        <div className="flex min-h-9 items-center gap-3">
          <Button type="submit" variant="primary" disabled={!host.trim()} loading={run.isPending}>
            检查证书
          </Button>
          <RunStatus
            running={run.isPending}
            runningText="连接中…"
            at={result?.at}
            ms={result?.ms}
            error={result?.error ? '连接失败' : result && !result.trusted ? '证书不受信任' : undefined}
            idle="尚未检查"
          />
        </div>
      </form>
      <Picks
        label="站点与证书:"
        items={picks}
        onPick={(v) => {
          setHost(v)
          go(v)
        }}
      />
      {result ? (
        <>
          {verdict}
          {leaf && (
            <Facts
              items={[
                ['地址', <Mono>{result.remote ?? result.address}</Mono>],
                ['协议', result.version ?? '—'],
                ['签发机构', leaf.issuer || '—'],
                ['有效期', `${dateText(leaf.not_before)} 至 ${dateText(leaf.not_after)}`],
                ['证书域名', (leaf.dns_names ?? []).join('、') || leaf.subject],
              ]}
            />
          )}
          {result.chain.length > 1 && (
            <details className="rounded-xl border border-border px-4 py-2.5 text-sm">
              <summary className="cursor-pointer font-medium">证书链 · {result.chain.length} 张</summary>
              <ol className="mt-2 grid gap-1.5">
                {result.chain.map((c, i) => (
                  <li key={i} className="grid gap-0.5">
                    <span>
                      {i + 1}. {c.subject}
                    </span>
                    <span className="text-xs text-muted">
                      签发者 {c.issuer} · 到期 {dateText(c.not_after)}
                    </span>
                  </li>
                ))}
              </ol>
            </details>
          )}
        </>
      ) : (
        <Placeholder>输入域名或点选已配置的站点开始检查。</Placeholder>
      )}
    </Panel>
  )
}
