import { useMutation } from '@tanstack/react-query'
import { useMemo, useState, type FormEvent, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { toast } from 'sonner'
import { Button, DISCARD_CONFIRM, Dialog, Field, Input, Select, Textarea, cn, useConfirm } from '@star/ui'
import { Check, Section } from '../../components/common'
import { Tabs } from '../../components/Tabs'
import { api } from '../../lib/api'
import {
  DraftError,
  IP_VERSIONS,
  draftFrom,
  endpoint,
  switchIPVersion,
  readWebhook,
  ruleFromDraft,
  usesAdvanced,
  visibility,
  webhookDraft,
  type Draft,
  type IPVersion,
  type NetInterface,
  type Pane,
  type RuleEntry,
  type RuleMode,
  type WebhookFields,
  type WebhookTestResult,
} from '../../lib/rules'

const MODE_KEY = 'starpanel.editor-mode'
const METHODS = ['POST', 'GET', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']
// IPv4 在规则里存为空字符串,Select 用占位值表示
const IPV4_OPTION = 'ipv4'
const IP_VERSION_HINTS: Record<IPVersion, string> = {
  '': '只接收 IPv4 连接。',
  ipv6: '只接收 IPv6 连接;转发目标可以是 IPv4,适合给只有 IPv4 的内网服务开放 IPv6 访问。',
  dual: '同一端口同时接收 IPv4 和 IPv6 连接,监听本机所有地址。',
}
const LISTEN_HINTS: Record<IPVersion, string> = {
  '': '输入本机 IPv4 和端口;只填端口或 IP 填 0.0.0.0 表示自动使用默认出口网卡的地址。',
  ipv6: '输入 [本机 IPv6]:端口;只填端口表示监听本机所有 IPv6 地址。',
  dual: '只需填写端口,同时监听所有 IPv4 和 IPv6 地址。',
}
const LISTEN_PLACEHOLDERS: Record<IPVersion, string> = { '': '192.168.1.10:18080', ipv6: '[2001:db8::10]:18080 或 18080', dual: '18080' }

// Radix Select 不允许空字符串作为选项值,默认事件 JSON 用这个占位
const LEGACY = '__legacy__'

const Code = ({ children }: { children: ReactNode }) => <code className="rounded bg-surface-2 px-1 font-mono text-[12px]">{children}</code>
const VARS = ['ip', 'port', 'address', 'rule_id', 'rule_name', 'protocol', 'event']

function Row({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cn('grid gap-4 sm:grid-cols-2', className)}>{children}</div>
}

export function RuleEditor({
  open,
  onOpenChange,
  mode,
  entry,
  interfaces,
  globalWebhook,
  onSaved,
  onGlobalSaved,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  mode: RuleMode
  entry: RuleEntry | null
  interfaces: NetInterface[]
  globalWebhook: WebhookFields
  onSaved: (entry: RuleEntry, created: boolean) => void
  onGlobalSaved: (g: WebhookFields) => void
}) {
  const rule = entry?.rule ?? null
  const noun = mode === 'forward' ? '转发规则' : '穿透规则'
  const [initial] = useState(() => draftFrom(rule))
  const [d, setD] = useState<Draft>(initial)
  const [simple, setSimple] = useState(() => mode === 'stun' && !usesAdvanced(rule) && localStorage.getItem(MODE_KEY) !== 'advanced')
  const [pane, setPane] = useState<Pane>('basic')
  const [error, setError] = useState('')
  const [testEndpoint, setTestEndpoint] = useState(entry?.status?.mapped ?? '')
  const [testResult, setTestResult] = useState<{ key: string; text: string; ok: boolean } | null>(null)
  const [globalNote, setGlobalNote] = useState<{ text: string; ok: boolean } | null>(null)
  const { confirm: ask, confirmNode } = useConfirm()
  const v = visibility(d, mode, simple)
  const dirty = useMemo(() => JSON.stringify(d) !== JSON.stringify(initial), [d, initial])
  const set = <K extends keyof Draft>(k: K, value: Draft[K]) => setD((p) => ({ ...p, [k]: value }))
  const text = (k: keyof Draft) => ({
    value: d[k] as string,
    onChange: (e: { target: { value: string } }) => set(k, e.target.value as never),
  })

  const save = useMutation({
    mutationFn: (body: Record<string, unknown>) =>
      api<RuleEntry>(rule ? `/api/rules/${encodeURIComponent(rule.id)}` : '/api/rules', { method: rule ? 'PUT' : 'POST', body }),
    onSuccess: (saved) => {
      onSaved(saved, !rule)
      toast.success(rule ? '已保存规则' : '已添加规则')
      onOpenChange(false)
    },
    onError: (e: Error) => setError(e.message),
  })

  // 试发结果对应的配置快照:配置改动后提示重新试发
  const testKey = JSON.stringify([
    d.name,
    d.protocol,
    d.public_host,
    testEndpoint,
    ...Object.entries(d)
      .filter(([k]) => k.startsWith('webhook_'))
      .map(([, x]) => x),
  ])
  const test = useMutation({
    mutationFn: (key: string) => {
      const draft: Record<string, unknown> = { name: d.name.trim(), protocol: d.protocol, public_host: d.public_host.trim() }
      readWebhook(d, draft, { verifyURL: '', protocol: d.protocol, publicHost: '' }, false)
      const ep = testEndpoint.trim()
      if (ep && !endpoint(ep)?.port) throw new Error('请输入用于测试的 IP 和端口。IPv6 地址须使用方括号。')
      return api<WebhookTestResult>('/api/rules/webhook/test', {
        method: 'POST',
        body: { rule: draft, ...(rule && { rule_id: rule.id }), ...(ep && { endpoint: ep }) },
        timeout: 65000,
      }).then((r) => ({ r, key }))
    },
    onSuccess: ({ r, key }) => {
      const parts = [
        r.ok ? '测试通过' : '测试失败',
        r.method,
        r.status_code && `HTTP ${r.status_code}`,
        Number.isFinite(r.elapsed_ms) && `${r.elapsed_ms} ms`,
        typeof r.matched === 'boolean' && (r.matched ? '已匹配响应关键字' : '响应未匹配关键字'),
        r.error,
      ]
      setTestResult({ key, text: parts.filter(Boolean).join(' · '), ok: r.ok })
    },
    onError: (e: Error, key) => setTestResult({ key, text: e.name === 'TimeoutError' ? '等待试发结果超时。' : e.message, ok: false }),
  })

  const saveGlobal = useMutation({
    mutationFn: async () => {
      const url = d.webhook_url.trim()
      if (!url) throw new Error('请先填写 Webhook 请求地址。')
      if (!d.webhook_method) throw new Error('全局 Webhook 需要选择自定义请求方式(不能用默认事件 JSON)。')
      const out: Record<string, unknown> = {}
      readWebhook(d, out, { verifyURL: '', protocol: d.protocol, publicHost: '' }, false)
      const ok = await ask({
        title: '保存为全局 Webhook?',
        body: '保存后,所有使用全局 Webhook 的规则会重新启动并使用新配置。',
        confirmLabel: '保存',
      })
      if (!ok) return null
      return api<WebhookFields>('/api/webhook-global', { method: 'PUT', body: out })
    },
    onSuccess: (g) => {
      if (!g) return
      onGlobalSaved(g)
      setGlobalNote({ text: '全局 Webhook 已保存。', ok: true })
    },
    onError: (e: Error) => setGlobalNote({ text: e.message, ok: false }),
  })

  function loadGlobal() {
    setD((p) => ({ ...p, ...webhookDraft(globalWebhook, p.verify_url) }))
    setGlobalNote({ text: '已载入全局配置。Token 和请求头不会回显,留空即保留原值。', ok: true })
  }

  function submit(e: FormEvent) {
    e.preventDefault()
    try {
      const body = ruleFromDraft(d, mode, simple, !!globalWebhook.webhook_url)
      setError('')
      save.mutate(body)
    } catch (err) {
      if (err instanceof DraftError) {
        if (err.pane !== pane && !(err.pane === 'network' && v.simple)) setPane(err.pane)
        if (err.pane === 'network' && v.simple) {
          setSimple(false)
          setPane('network')
        }
      }
      setError((err as Error).message)
    }
  }

  async function cancel() {
    if (save.isPending) return
    if (dirty && !(await ask(DISCARD_CONFIRM))) return
    onOpenChange(false)
  }

  function switchMode(next: 'simple' | 'advanced') {
    setSimple(next === 'simple')
    localStorage.setItem(MODE_KEY, next)
    if (next === 'simple' && pane === 'network') setPane('basic')
  }

  const panes: { value: Pane; label: string }[] = [
    { value: 'basic', label: mode === 'stun' ? '基础与转发' : '基础与监听' },
    ...(!v.simple ? [{ value: 'network' as Pane, label: mode === 'stun' ? '网络与验证' : '网络' }] : []),
    ...(mode === 'stun' ? [{ value: 'webhook' as Pane, label: v.simple ? 'Webhook' : 'Webhook 与脚本' }] : []),
  ]
  const shownPane = panes.some((p) => p.value === pane) ? pane : 'basic'
  const g = globalWebhook
  const globalSummary = !g.webhook_url
    ? '尚未设置全局 Webhook。取消勾选后填写配置,点「保存为全局 Webhook」即可创建。'
    : `${v.useGlobal ? '当前使用' : '全局配置'}:${g.webhook_method || 'POST'} ${g.webhook_url}${g.webhook_bearer_token_set ? ' · 已设置 Token' : ''}${
        g.webhook_url.startsWith('http://') ? ' · HTTP 明文' : ''
      }。修改全局配置会立即作用于所有使用它的规则。`
  const trigger = d.webhook_trigger === 'mapped'

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={`${rule ? '编辑' : '添加'}${noun}`}
      dirty={dirty}
      busy={save.isPending}
      className="max-w-3xl"
      footer={
        <>
          {error && (
            <p className="mr-auto text-sm text-danger" role="alert">
              {error}
            </p>
          )}
          <Button onClick={() => void cancel()} disabled={save.isPending}>
            取消
          </Button>
          <Button variant="primary" type="submit" form="rule-form" loading={save.isPending}>
            保存规则
          </Button>
        </>
      }
    >
      <form id="rule-form" onSubmit={submit} noValidate className="grid gap-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Tabs id="rule-pane" value={shownPane} onChange={setPane} items={panes} />
          {mode === 'stun' && (
            <Tabs
              id="rule-mode"
              value={simple ? 'simple' : 'advanced'}
              onChange={switchMode}
              items={[
                { value: 'simple', label: '简易' },
                { value: 'advanced', label: '高级' },
              ]}
            />
          )}
        </div>

        {shownPane === 'basic' && (
          <div className="grid gap-6 md:grid-cols-2">
            <Section title="基础设置">
              <Field label="规则名称" required>
                <Input {...text('name')} maxLength={100} autoComplete="off" placeholder="例如 家庭 Web 服务" />
              </Field>
              <Field label="协议">
                <Select
                  value={d.protocol}
                  onValueChange={(p) => set('protocol', p as Draft['protocol'])}
                  options={[
                    { value: 'tcp', label: mode === 'stun' ? 'IPv4 TCP' : 'TCP' },
                    { value: 'udp', label: mode === 'stun' ? 'IPv4 UDP' : 'UDP' },
                  ]}
                />
              </Field>
              {mode === 'forward' && (
                <Field label="IP 版本" hint={IP_VERSION_HINTS[d.ip_version]}>
                  <Select
                    value={d.ip_version || IPV4_OPTION}
                    onValueChange={(x) => setD((p) => switchIPVersion(p, (x === IPV4_OPTION ? '' : x) as IPVersion))}
                    options={(Object.keys(IP_VERSIONS) as IPVersion[]).map((k) => ({ value: k || IPV4_OPTION, label: IP_VERSIONS[k] }))}
                  />
                </Field>
              )}
              <Check checked={d.enabled} onChange={(x) => set('enabled', x)}>
                启用规则
              </Check>
            </Section>
            <Section title={mode === 'stun' ? '转发' : '监听与转发'}>
              {mode === 'forward' && (
                <Field label={d.ip_version === 'dual' ? '本地监听端口' : '本地监听地址'} required hint={LISTEN_HINTS[d.ip_version]}>
                  <Input {...text('listen')} inputMode="url" placeholder={LISTEN_PLACEHOLDERS[d.ip_version]} spellCheck={false} />
                </Field>
              )}
              {v.target && (
                <Field label="转发目标" required>
                  <Input {...text('target')} inputMode="url" placeholder="127.0.0.1:8080" spellCheck={false} />
                </Field>
              )}
              {mode === 'stun' && !v.simple && (
                <>
                  <Check checked={d.bind_only} onChange={(x) => set('bind_only', x)}>
                    仅建立映射,由路由器转发(不使用内置转发,需固定监听端口)
                  </Check>
                  {v.bindOnly && (
                    <p className="text-xs leading-relaxed text-muted">
                      同时勾选 UPnP 时,填写的转发目标须为局域网 IPv4:端口,路由器会把外部端口直接转到该地址;未勾选 UPnP 时需在路由器上手动配置端口转发。
                    </p>
                  )}
                </>
              )}
            </Section>
          </div>
        )}

        {shownPane === 'network' && (
          <div className="grid gap-6 md:grid-cols-2">
            <Section title={mode === 'stun' ? '本地监听与网关' : '网卡与网关'}>
              {mode === 'stun' && (
                <Row>
                  <Field label="本地 IP">
                    <Input {...text('listenIP')} inputMode="decimal" placeholder="留空自动" />
                  </Field>
                  <Field label="本地端口">
                    <Input {...text('listenPort')} type="number" min={0} max={65535} placeholder="留空随机" />
                  </Field>
                </Row>
              )}
              <Field label="网卡" hint={mode === 'stun' ? '一般不用填写:自动使用默认出口网卡的地址和随机端口。勾选「仅建立映射」时需要固定端口。' : undefined}>
                <Input
                  {...text('interface')}
                  list="interface-names"
                  disabled={d.ip_version === 'dual'}
                  placeholder={mode === 'stun' ? '留空自动' : d.ip_version === 'dual' ? '双栈监听所有网卡' : '留空使用监听地址'}
                />
              </Field>
              <datalist id="interface-names">
                {interfaces.map((i) => (
                  <option key={i.name} value={i.name} label={(i.addresses ?? []).join('、')} />
                ))}
              </datalist>
              {mode === 'stun' && (
                <>
                  <div className="grid gap-2">
                    <Check checked={d.upnp} onChange={(x) => set('upnp', x)}>
                      UPnP 自动映射
                    </Check>
                    <Input {...text('upnp_gateway')} disabled={!d.upnp} inputMode="decimal" placeholder="UPnP 网关,留空自动发现" aria-label="UPnP 网关" />
                    <p className="text-xs leading-relaxed text-muted">请路由器把同号外部端口映射到监听端口,每 60 秒续约,停用规则时删除。</p>
                  </div>
                  <Field label="NAT-PMP 网关">
                    <Input {...text('natpmp_gateway')} inputMode="decimal" placeholder="192.168.1.1" />
                  </Field>
                </>
              )}
              {d.ip_version && mode === 'forward' ? (
                <p className="text-xs leading-relaxed text-muted">自动放行入站端口目前只支持 IPv4 规则;IPv6 端口请在防火墙(ip6tables)中手动放行。</p>
              ) : (
                <Check checked={d.firewall_auto} onChange={(x) => set('firewall_auto', x)}>
                  Linux 自动放行入站端口
                </Check>
              )}
            </Section>
            <Section title={mode === 'stun' ? '检测与保活' : '检测间隔'}>
              {mode === 'stun' && (
                <Field
                  label="STUN 服务器"
                  hint={
                    <>
                      每行一个主机:端口;留空时跟随{' '}
                      <Link to="/traversal?tab=settings" className="text-accent hover:underline">
                        全局 STUN 列表
                      </Link>
                      。
                    </>
                  }
                >
                  <Textarea {...text('stun_servers')} rows={2} spellCheck={false} placeholder="每行一个主机:端口" />
                </Field>
              )}
              {v.keepalive && (
                <Field label="TCP 保活 URL">
                  <Input {...text('keepalive_url')} type="url" placeholder="留空使用默认地址" />
                </Field>
              )}
              <Row>
                <Field label="检测间隔(秒)">
                  <Input {...text('interval_seconds')} type="number" min={5} max={300} />
                </Field>
                <Field label="最大并发连接">
                  <Input {...text('max_connections')} type="number" min={1} max={4096} placeholder="1024" />
                </Field>
              </Row>
              <p className="-mt-2 text-xs leading-relaxed text-muted">并发连接:TCP 为同时转发的连接数,UDP 为会话数。留空使用默认值 1024。</p>
            </Section>
            {v.delivery && (
              <Section title={mode === 'stun' ? 'HTTPS 与公网验证' : 'HTTPS 证书'} className="md:col-span-2">
                {v.tls && (
                  <Row>
                    <Field label="TLS 证书路径">
                      <Input {...text('tls_cert')} placeholder="fullchain.pem" spellCheck={false} />
                    </Field>
                    <Field label="TLS 私钥路径">
                      <Input {...text('tls_key')} placeholder="privkey.pem" spellCheck={false} />
                    </Field>
                  </Row>
                )}
                {mode === 'stun' && (
                  <>
                    <Field
                      label="公网验证服务"
                      hint="从外网连一次映射地址,确认外部真能连进来。可用自建的 starpanel verify,或 Cloudflare Worker 版(只支持 TCP,见 deploy/verifier-worker)。"
                    >
                      <Input {...text('verify_url')} type="url" placeholder="https://starpanel-verifier.example.workers.dev/verify" />
                    </Field>
                    {v.publicHost && (
                      <Field label="公开 HTTPS 域名" hint="域名须与 TLS 证书一致。留空时验证 TCP 入站。">
                        <Input {...text('public_host')} placeholder="home.example.com" spellCheck={false} />
                      </Field>
                    )}
                    <Check checked={d.verify_disabled} onChange={(x) => set('verify_disabled', x)}>
                      暂停公网验证及依赖公网验证的 Webhook
                    </Check>
                  </>
                )}
              </Section>
            )}
          </div>
        )}

        {shownPane === 'webhook' && (
          <div className="grid gap-6">
            <Section>
              <Check checked={d.webhook_global} onChange={(x) => set('webhook_global', x)}>
                使用全局 Webhook
              </Check>
              <p className="-mt-2 break-all text-xs leading-relaxed text-muted">{globalSummary}</p>
            </Section>
            {!v.useGlobal && (
              <Section>
                <Field
                  label="Webhook 请求地址"
                  hint={
                    <>
                      留空停用(下面的参数不会保存)。地址、请求体和自定义请求头可使用{' '}
                      {VARS.map((x, i) => (
                        <span key={x}>
                          {i > 0 && '、'}
                          <Code>{`#{${x}}`}</Code>
                        </span>
                      ))}
                      。
                    </>
                  }
                >
                  <Input {...text('webhook_url')} inputMode="url" maxLength={4096} placeholder="https://updates.example.com/api/set(也支持内网 http://)" />
                </Field>
                {v.ownWebhook && (
                  <Field label="请求方式">
                    <Select
                      value={d.webhook_method || LEGACY}
                      onValueChange={(m) => set('webhook_method', m === LEGACY ? '' : m)}
                      options={[...METHODS.map((m) => ({ value: m, label: m })), { value: LEGACY, label: 'POST · 默认事件 JSON' }]}
                    />
                  </Field>
                )}
                <div className="flex flex-wrap items-center gap-2">
                  {g.webhook_url && (
                    <Button size="sm" onClick={loadGlobal}>
                      载入全局配置
                    </Button>
                  )}
                  <Button size="sm" onClick={() => saveGlobal.mutate()} loading={saveGlobal.isPending}>
                    保存为全局 Webhook
                  </Button>
                </div>
                <p className={cn('-mt-2 text-xs leading-relaxed', globalNote ? (globalNote.ok ? 'text-success' : 'text-danger') : 'text-muted')} role="status">
                  {globalNote?.text ?? '多条规则共用同一接口时,把当前配置存为全局,其它规则勾选「使用全局 Webhook」即可,无需重复填写地址和令牌。'}
                </p>
                {v.plainHTTP && (
                  <p className="rounded-lg bg-warning-soft px-3 py-2 text-xs text-warning">
                    当前使用 HTTP:请求内容(含 Token 和请求头)以明文传输,仅建议用于可信的局域网接口。
                  </p>
                )}
                {v.ownWebhook && !v.custom && <p className="text-xs text-muted">使用内置 JSON 格式和进程级认证。选择自定义请求方式可配置模板和重试。</p>}
                {v.ownWebhook && (
                  <details className="rounded-xl border border-border px-4 py-3">
                    <summary className="cursor-pointer text-sm font-medium">测试发送</summary>
                    <div className="mt-3 grid gap-3">
                      <p className="text-xs leading-relaxed text-muted">使用当前表单发送一次真实请求,接收端可能执行相应操作。测试不保存规则,也不会自动重试。</p>
                      <div className="flex flex-wrap items-end gap-2">
                        <Field
                          label="模板用 IP 和端口"
                          className="min-w-0 flex-1"
                          hint={
                            <>
                              已有公网映射时会预填。IPv6 示例为 <Code>[2001:db8::1]:12345</Code>。
                            </>
                          }
                        >
                          <Input
                            value={testEndpoint}
                            onChange={(e) => setTestEndpoint(e.target.value)}
                            onKeyDown={(e) => e.key === 'Enter' && e.preventDefault()}
                            inputMode="url"
                            maxLength={96}
                            placeholder="198.51.100.1:12345"
                          />
                        </Field>
                        <Button
                          onClick={() => test.mutate(testKey)}
                          loading={test.isPending}
                          disabled={save.isPending || !d.webhook_url.trim()}
                          tooltip={d.webhook_url.trim() ? undefined : '请先填写请求地址'}
                          className="mb-6"
                        >
                          {test.isPending ? '正在发送…' : '发送测试请求'}
                        </Button>
                      </div>
                      {testResult && (
                        <p role="status" className={cn('text-sm', testResult.key !== testKey ? 'text-muted' : testResult.ok ? 'text-success' : 'text-danger')}>
                          {testResult.key !== testKey ? '配置已修改,请重新试发以验证当前设置。' : testResult.text}
                        </p>
                      )}
                    </div>
                  </details>
                )}
              </Section>
            )}
            {v.custom && (
              <div className="grid gap-6 md:grid-cols-2">
                <Section title="请求内容">
                  <Field
                    label="触发条件"
                    hint={
                      trigger
                        ? '发现公网 IP 和端口便推送。请先确认映射在外网可访问。'
                        : v.tcp
                          ? '外网 TCP 握手成功后推送;填写公开 HTTPS 域名时改为检测 HTTPS 可访问且证书可信。需要公网验证服务。'
                          : '公网探针确认 UDP 可达后推送。需要配置公网验证服务。'
                    }
                  >
                    <Select
                      value={d.webhook_trigger}
                      onValueChange={(x) => set('webhook_trigger', x)}
                      options={[
                        { value: 'verified', label: '通过公网验证' },
                        { value: 'mapped', label: '获得 STUN 公网映射' },
                      ]}
                    />
                  </Field>
                  {v.hasBody && (
                    <Field label="请求体">
                      <Textarea {...text('webhook_body')} rows={4} spellCheck={false} placeholder={'{"target":"https://host.example.com:#{port}"}'} />
                    </Field>
                  )}
                  <Field label="Bearer Token">
                    <Input {...text('webhook_bearer_token')} autoComplete="off" spellCheck={false} maxLength={2055} placeholder="可选" />
                  </Field>
                  <Field label="自定义请求头" hint="每行一个「名称: 值」,也可直接填写 Authorization: Bearer …。清空即删除。">
                    <Textarea {...text('webhook_headers')} rows={2} spellCheck={false} placeholder="例如 Content-Type: application/json" />
                  </Field>
                </Section>
                <Section title="响应与重试">
                  <Row>
                    <Field label="单次超时(秒)">
                      <Input {...text('webhook_timeout_seconds')} type="number" min={1} max={60} />
                    </Field>
                    <Field label="重试策略">
                      <Select
                        value={d.webhook_retry_strategy}
                        onValueChange={(x) => set('webhook_retry_strategy', x)}
                        disabled={!v.hasRetry}
                        options={[
                          { value: 'fixed', label: '固定间隔' },
                          { value: 'exponential', label: '指数退避' },
                        ]}
                      />
                    </Field>
                  </Row>
                  <Row>
                    <Field label="失败后重试次数">
                      <Input {...text('webhook_retries')} type="number" min={0} max={10} />
                    </Field>
                    <Field label="重试间隔(秒)">
                      <Input {...text('webhook_retry_interval_seconds')} type="number" min={1} max={300} disabled={!v.hasRetry} />
                    </Field>
                  </Row>
                  <Field
                    label="成功状态码"
                    hint={
                      <>
                        用逗号分隔状态码或状态码组,例如 <Code>200,204</Code> 或 <Code>2xx</Code>。
                      </>
                    }
                  >
                    <Input {...text('webhook_success_statuses')} maxLength={120} placeholder="默认 2xx,例如 200,204" />
                  </Field>
                  {v.matchBody && (
                    <Field
                      label="成功响应关键字"
                      hint={
                        <>
                          填写后,响应状态码符合要求且响应体包含该字符串时才算成功,区分大小写。注意 <Code>{'"success":false'}</Code> 也包含 success,
                          建议写完整的键值,如 <Code>{'"state":"success"'}</Code>。
                        </>
                      }
                    >
                      <Input {...text('webhook_success_contains')} maxLength={1024} placeholder={'例如 "state":"success"'} />
                    </Field>
                  )}
                </Section>
                <Section title="回读校验">
                  <p className="text-xs text-text-muted">
                    接收方返回成功不代表已经生效(并发写入互相覆盖、缓存、最终一致的存储都会让它仍返回旧地址)。填写后,每次发送成功会读取回读地址确认已是当前地址,
                    最多等约 2 分钟;仍不一致就重新发送,共 3 轮。之后每 10 分钟再回读一次,发现被改回旧地址会重新发送。
                  </p>
                  <Field
                    label="回读地址"
                    hint={
                      <>对外提供地址的公开 URL,例如跳转链接或纯文本地址接口。用 GET 读取、不跟随跳转(检查 Location 和响应内容)、不携带上面的 Token 和请求头。</>
                    }
                  >
                    <Input {...text('webhook_check_url')} maxLength={4096} spellCheck={false} placeholder="例如 https://go.example.com/home" />
                  </Field>
                  <Field
                    label="期望包含"
                    hint={
                      <>
                        回读内容须包含的文字,可用 <Code>#{'{port}'}</Code>、<Code>#{'{ip}'}</Code>、<Code>#{'{address}'}</Code>。例如目标是域名加端口时填{' '}
                        <Code>:#{'{port}'}</Code>。
                      </>
                    }
                  >
                    <Input {...text('webhook_check_contains')} maxLength={1024} spellCheck={false} placeholder=":#{port}" />
                  </Field>
                </Section>
              </div>
            )}
            {!v.simple && (
              <Section title="地址变化时执行脚本">
                <Field
                  label="脚本"
                  hint={
                    <>
                      公网映射地址变化时执行一次,留空不执行。可使用 <Code>#{'{ip}'}</Code>、<Code>#{'{port}'}</Code>、<Code>#{'{address}'}</Code>,以及环境变量{' '}
                      <Code>STARPANEL_IP</Code>、<Code>STARPANEL_PORT</Code>、<Code>STARPANEL_RULE_NAME</Code> 等。超过 60 秒会被终止,输出记录在规则日志中。
                    </>
                  }
                >
                  <Textarea
                    {...text('script')}
                    rows={3}
                    maxLength={4096}
                    spellCheck={false}
                    placeholder={'例如 wget -qO- "http://192.168.1.1/set?addr=#{address}"'}
                  />
                </Field>
              </Section>
            )}
          </div>
        )}
      </form>
      {confirmNode}
    </Dialog>
  )
}
