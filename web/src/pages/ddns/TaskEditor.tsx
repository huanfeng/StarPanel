import { useMutation } from '@tanstack/react-query'
import { useMemo, useState, type FormEvent, type ReactNode } from 'react'
import { toast } from 'sonner'
import { Button, DISCARD_CONFIRM, Dialog, Field, Input, Select, Textarea, cn, useConfirm } from '@star/ui'
import { Check, Section } from '../../components/common'
import { api } from '../../lib/api'
import {
  FLAG_LABELS,
  MAX_PICK_INDEX,
  draftFrom,
  pickedIndex,
  stripPrefix,
  taskFromDraft,
  type DDNSData,
  type Draft,
  type Family,
  type NetInterface,
  type Pick,
  type TaskView,
} from '../../lib/ddns'

const Code = ({ children }: { children: ReactNode }) => <code className="rounded bg-surface-2 px-1 font-mono text-[12px]">{children}</code>
function Row({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cn('grid gap-4 sm:grid-cols-2', className)}>{children}</div>
}

export function TaskEditor({
  open,
  onOpenChange,
  view,
  data,
  onSaved,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  view: TaskView | null
  data: DDNSData
  onSaved: (view: TaskView, created: boolean) => void
}) {
  const task = view?.task ?? null
  const [initial] = useState(() => draftFrom(task, data.accounts))
  const [d, setD] = useState<Draft>(initial)
  const [error, setError] = useState('')
  const { confirm: ask, confirmNode } = useConfirm()
  const dirty = useMemo(() => JSON.stringify(d) !== JSON.stringify(initial), [d, initial])
  const set = <K extends keyof Draft>(k: K, value: Draft[K]) => setD((p) => ({ ...p, [k]: value }))
  const text = (k: keyof Draft) => ({
    value: d[k] as string,
    onChange: (e: { target: { value: string } }) => set(k, e.target.value as never),
  })

  const save = useMutation({
    mutationFn: (body: Record<string, unknown>) =>
      api<TaskView>(task ? `/api/ddns/${encodeURIComponent(task.id)}` : '/api/ddns', { method: task ? 'PUT' : 'POST', body }),
    onSuccess: (saved) => {
      onSaved(saved, !task)
      toast.success(task ? '已保存任务' : '已添加任务')
      onOpenChange(false)
    },
    onError: (e: Error) => setError(e.message),
  })

  function submit(e: FormEvent) {
    e.preventDefault()
    try {
      const body = taskFromDraft(d, task?.id ?? null, data.accounts.length > 0)
      setError('')
      save.mutate(body)
    } catch (err) {
      setError((err as Error).message)
    }
  }
  async function cancel() {
    if (save.isPending) return
    if (dirty && !(await ask(DISCARD_CONFIRM))) return
    onOpenChange(false)
  }

  // 网卡、规则、账号下拉:当前值已不存在时也列出来,避免静默丢失
  const ifaceOptions = data.interfaces.map((i) => {
    const addrs = (i.addresses ?? []).map(stripPrefix)
    return { value: i.name, label: i.name, hint: addrs.length ? addrs.join('、') : '无地址' }
  })
  if (d.source_interface && !ifaceOptions.some((o) => o.value === d.source_interface))
    ifaceOptions.push({ value: d.source_interface, label: `${d.source_interface}(当前不可用)`, hint: '' })
  const ruleOptions = data.rules.map((r) => ({
    value: r.id,
    label: r.name,
    hint: `${r.address || '暂无映射'} · ${!r.probed ? '未配探针,直接采用映射' : r.verified ? '已通过公网验证' : '未通过公网验证'}`,
  }))
  if (d.source_rule && !ruleOptions.some((o) => o.value === d.source_rule))
    ruleOptions.push({ value: d.source_rule, label: `${d.source_rule}(规则已不存在)`, hint: '' })
  const usable = data.accounts.filter((a) => a.provider === 'cloudflare')
  const accountOptions = usable.map((a) => ({ value: a.id, label: a.name }))
  if (d.account && !usable.some((a) => a.id === d.account)) accountOptions.push({ value: d.account, label: '(账号已不存在)' })

  const iface = data.interfaces.find((i) => i.name === d.source_interface)
  const ifaceHint = data.interfaces.length ? '选择用于读取公网地址的网卡。' : '没有发现可用网卡。'
  const families: Family[] = d.ip_version === 'both' ? ['ipv4', 'ipv6'] : [d.ip_version]
  const rule = data.rules.find((r) => r.id === d.source_rule)
  const ruleHint =
    (rule
      ? `${!rule.probed ? '该规则未配置公网探针,获得 STUN 映射后即采用。' : rule.verified ? '该规则的公网映射已通过公网验证。' : '该规则配置了公网探针,验证通过前不会更新。'}当前映射:${rule.address || '暂无'}。`
      : data.rules.length
        ? '选择提供公网映射的穿透规则。'
        : '还没有可用的 STUN 规则。') + (d.ip_version !== 'ipv4' ? 'STUN 规则通常只提供 IPv4 公网地址。' : '')
  const urls = data.default_http_urls
  const defaults = d.ip_version === 'ipv6' ? urls?.ipv6 : d.ip_version === 'both' ? [...(urls?.ipv4 ?? []), ...(urls?.ipv6 ?? [])] : urls?.ipv4
  const retrying = Number(d.wh_retries) > 0
  const wh = task?.webhook

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={task ? '编辑任务' : '添加任务'}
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
          <Button variant="primary" type="submit" form="task-form" loading={save.isPending}>
            保存任务
          </Button>
        </>
      }
    >
      <form id="task-form" onSubmit={submit} noValidate className="grid gap-6 md:grid-cols-2">
        <Section title="基本信息">
          <Field label="任务名称" required>
            <Input {...text('name')} maxLength={100} autoComplete="off" placeholder="例如 家里 NAS" />
          </Field>
          <Row>
            <Field label="IP 版本">
              <Select
                value={d.ip_version}
                onValueChange={(x) => set('ip_version', x as Draft['ip_version'])}
                options={[
                  { value: 'ipv4', label: '仅 IPv4(A 记录)' },
                  { value: 'ipv6', label: '仅 IPv6(AAAA 记录)' },
                  { value: 'both', label: 'IPv4 与 IPv6' },
                ]}
              />
            </Field>
            <Field label="检查间隔(秒)">
              <Input {...text('interval_seconds')} type="number" min={30} max={86400} />
            </Field>
          </Row>
          <Check checked={d.enabled} onChange={(x) => set('enabled', x)}>
            启用任务
          </Check>
        </Section>
        <Section title="域名">
          <Field label="需要更新的域名" required hint="每行一个完整域名。">
            <Textarea {...text('domains')} rows={4} spellCheck={false} autoCapitalize="off" placeholder={'每行一个,例如\nnas.example.com\nhome.example.com'} />
          </Field>
        </Section>

        <Section title="IP 来源" className="md:col-span-2">
          <Row>
            <Field label="获取方式">
              <Select
                value={d.source_type}
                onValueChange={(x) => set('source_type', x as Draft['source_type'])}
                options={[
                  { value: 'interface', label: '读取网卡地址' },
                  { value: 'http', label: '通过 HTTP 查询公网 IP' },
                  { value: 'rule', label: '使用 STUN 规则的公网映射' },
                ]}
              />
            </Field>
            {d.source_type === 'interface' && (
              <Field label="网卡" hint={ifaceHint}>
                <Select value={d.source_interface} onValueChange={(x) => set('source_interface', x)} options={ifaceOptions} placeholder="请选择网卡" />
              </Field>
            )}
            {d.source_type === 'interface' && (
              <Field label="地址选择" hint={PICK_HINTS[d.source_pick]}>
                <Select
                  value={d.source_pick}
                  onValueChange={(x) => set('source_pick', x as Pick)}
                  options={[
                    { value: 'smart', label: '智能选择' },
                    { value: 'index', label: '按序号' },
                    { value: 'match', label: '按前缀/后缀匹配' },
                  ]}
                />
              </Field>
            )}
            {d.source_type === 'rule' && (
              <Field label="STUN 规则" hint={ruleHint}>
                <Select value={d.source_rule} onValueChange={(x) => set('source_rule', x)} options={ruleOptions} placeholder="请选择规则" />
              </Field>
            )}
          </Row>
          {d.source_type === 'interface' && d.source_pick === 'index' && (
            <Field label="地址序号" hint="按下方列表的序号;同时更新 IPv4 和 IPv6 时,两种地址各取这个序号。">
              <Input {...text('source_index')} type="number" min={1} max={MAX_PICK_INDEX} className="max-w-32" />
            </Field>
          )}
          {d.source_type === 'interface' && d.source_pick === 'match' && (
            <Field
              label="匹配规则"
              hint="每行一条,取第一个匹配的地址:网段如 2001:db8::/32、203.0.113.0/24,单个地址,或 IPv6 接口 ID(后 64 位)如 ::1234——前缀变化后仍能选中同一台设备。某种 IP 没有对应规则时按智能选择。"
            >
              <Textarea
                {...text('source_match')}
                rows={2}
                spellCheck={false}
                autoCapitalize="off"
                className="font-mono text-[13px]"
                placeholder={'::1234\n203.0.113.0/24'}
              />
            </Field>
          )}
          {d.source_type === 'interface' && iface && (
            <CandidateList iface={iface} families={families} pick={d.source_pick} index={Number(d.source_index)} match={d.source_match} />
          )}
          {d.source_type === 'http' && (
            <Field
              label="查询地址"
              hint="留空使用内置列表。每行一个 http(s) 地址,返回纯文本 IP;按顺序尝试,第一个返回合法公网 IP 的即采用,失败的地址会记一条警告日志。"
            >
              <Textarea
                {...text('http_urls')}
                rows={4}
                spellCheck={false}
                autoCapitalize="off"
                className="font-mono text-[13px]"
                placeholder={defaults?.length ? `留空使用内置列表:\n${defaults.join('\n')}` : '留空使用内置列表'}
              />
            </Field>
          )}
        </Section>

        <Section title="服务商" className="md:col-span-2">
          <Row>
            <Field label="更新方式">
              <Select
                value={d.provider}
                onValueChange={(x) => set('provider', x as Draft['provider'])}
                options={[
                  { value: 'cloudflare', label: 'Cloudflare' },
                  { value: 'webhook', label: '自定义 Webhook' },
                ]}
              />
            </Field>
            {d.provider === 'cloudflare' && (
              <Field label="Cloudflare 账号" hint="Token 保存在账号里,在「DNS 账号」标签页中添加或修改。">
                <Select
                  value={d.account}
                  onValueChange={(x) => set('account', x)}
                  options={accountOptions}
                  placeholder={usable.length ? '请选择账号' : '还没有账号,请先在「DNS 账号」中添加'}
                />
              </Field>
            )}
          </Row>
          {d.provider === 'cloudflare' ? (
            <>
              <Row>
                <Field label="Zone ID(可选)">
                  <Input {...text('cf_zone_id')} maxLength={64} autoComplete="off" spellCheck={false} placeholder="留空则按域名自动查找" />
                </Field>
                <Field label="TTL(秒)" hint="1 表示自动。">
                  <Input {...text('cf_ttl')} type="number" min={1} max={86400} />
                </Field>
              </Row>
              <Check checked={d.cf_proxied} onChange={(x) => set('cf_proxied', x)}>
                通过 Cloudflare 代理(橙色云朵)
              </Check>
              {d.source_type === 'rule' && (
                <Field
                  label="SRV 记录(可选)"
                  hint="记录目标为第一个域名,端口取 STUN 映射端口,端口变化时自动更新。支持 SRV 的客户端(如 Minecraft)可直接用域名连接,无需记端口。"
                >
                  <Textarea {...text('cf_srv_names')} rows={2} spellCheck={false} placeholder="每行一个,例如 _http._tcp.home.example.com" />
                </Field>
              )}
            </>
          ) : (
            <>
              <Field
                label="请求地址"
                hint={
                  <>
                    地址、请求体和自定义请求头可使用 <Code>#{'{ip}'}</Code>、<Code>#{'{domain}'}</Code>、<Code>#{'{ip_version}'}</Code>(值为 ipv4 或 ipv6);IP
                    来源为 STUN 规则时还可用 <Code>#{'{port}'}</Code>、<Code>#{'{address}'}</Code>,端口变化也会重新发送。每个域名、每种 IP
                    版本单独发送一次请求。
                  </>
                }
              >
                <Input
                  {...text('wh_url')}
                  inputMode="url"
                  maxLength={4096}
                  autoComplete="off"
                  placeholder="https://updates.example.com/api/set?host=#{domain}&ip=#{ip}"
                />
              </Field>
              <Row>
                <Field label="请求方式">
                  <Select
                    value={d.wh_method}
                    onValueChange={(x) => set('wh_method', x)}
                    options={['POST', 'GET', 'PUT', 'PATCH', 'DELETE'].map((m) => ({ value: m, label: m }))}
                  />
                </Field>
                <Field label="单次超时(秒)">
                  <Input {...text('wh_timeout_seconds')} type="number" min={1} max={60} />
                </Field>
              </Row>
              {d.wh_method !== 'GET' && (
                <Field label="请求体">
                  <Textarea {...text('wh_body')} rows={4} spellCheck={false} placeholder={'{"domain":"#{domain}","ip":"#{ip}"}'} />
                </Field>
              )}
              <Row>
                <div className="grid content-start gap-2">
                  <Field label="Bearer Token">
                    <Input
                      {...text('wh_bearer_token')}
                      type="password"
                      autoComplete="new-password"
                      maxLength={2055}
                      placeholder={wh?.bearer_token_set ? '已设置,留空保留' : '可选'}
                    />
                  </Field>
                  {wh?.bearer_token_set && (
                    <Check checked={d.wh_clear_token} onChange={(x) => set('wh_clear_token', x)}>
                      清除已保存的 Token
                    </Check>
                  )}
                </div>
                <div className="grid content-start gap-2">
                  <Field
                    label="自定义请求头"
                    hint={
                      wh?.header_names?.length
                        ? `已设置 ${wh.header_names.join('、')}。留空保留,新输入会替换现有请求头。`
                        : '也可直接填写 Authorization: Bearer …。'
                    }
                  >
                    <Textarea {...text('wh_headers')} rows={2} spellCheck={false} placeholder="每行一个,例如 Content-Type: application/json" />
                  </Field>
                  {!!wh?.header_names?.length && (
                    <Check checked={d.wh_clear_headers} onChange={(x) => set('wh_clear_headers', x)}>
                      清除已保存的请求头
                    </Check>
                  )}
                </div>
              </Row>
              <Row>
                <Field label="失败后重试次数">
                  <Input {...text('wh_retries')} type="number" min={0} max={5} />
                </Field>
                <Field label="重试间隔(秒)">
                  <Input {...text('wh_retry_interval_seconds')} type="number" min={1} max={300} disabled={!retrying} />
                </Field>
              </Row>
              <Row>
                <Field label="重试策略">
                  <Select
                    value={d.wh_retry_strategy}
                    onValueChange={(x) => set('wh_retry_strategy', x)}
                    disabled={!retrying}
                    options={[
                      { value: 'fixed', label: '固定间隔' },
                      { value: 'exponential', label: '指数退避' },
                    ]}
                  />
                </Field>
                <Field
                  label="成功状态码"
                  hint={
                    <>
                      逗号分隔,可写状态码组,例如 <Code>200,204</Code> 或 <Code>2xx</Code>。
                    </>
                  }
                >
                  <Input {...text('wh_success_statuses')} maxLength={120} placeholder="默认 2xx,例如 200,204" />
                </Field>
              </Row>
              <Field label="成功响应关键字" hint="填写后,响应体须包含该字符串(区分大小写)才算成功。">
                <Input {...text('wh_success_contains')} maxLength={1024} placeholder="例如 success" />
              </Field>
            </>
          )}
        </Section>
      </form>
      {confirmNode}
    </Dialog>
  )
}

const PICK_HINTS: Record<Pick, string> = {
  smart: '优先长期稳定的地址,避开 IPv6 临时(隐私扩展)和已弃用的地址;多个时按固定顺序取第一个。',
  index: '取下方列表中的第 N 个地址。网卡地址增减后序号可能对应到其他地址。',
  match: '取第一个符合规则的地址,适合固定后缀的 IPv6。',
}

/** 网卡上可发布的公网地址,按选择顺序编号,并标出按当前设置会采用哪一个。 */
function CandidateList({ iface, families, pick, index, match }: { iface: NetInterface; families: Family[]; pick: Pick; index: number; match: string }) {
  const patterns = match
    .split(/\r?\n/)
    .map((x) => x.trim())
    .filter(Boolean)
  return (
    <div className="grid gap-3 rounded-lg border border-border bg-surface-2/50 p-3 text-xs sm:grid-cols-2">
      {families.map((family) => {
        const list = iface.candidates?.[family] ?? []
        const chosen = pickedIndex(list, pick, index, patterns, family)
        return (
          <div key={family} className="min-w-0">
            <div className="mb-1.5 font-medium text-muted">{family === 'ipv4' ? 'IPv4' : 'IPv6'} 公网地址</div>
            {list.length === 0 ? (
              <div className="text-muted">该网卡没有可发布的公网 {family === 'ipv4' ? 'IPv4' : 'IPv6'} 地址</div>
            ) : (
              <ol className="grid gap-1">
                {list.map((c, i) => (
                  <li key={c.address} className={cn('flex min-w-0 items-center gap-2', i === chosen ? 'text-success' : 'text-text')}>
                    <span className="w-4 shrink-0 text-right font-mono text-muted">{i + 1}</span>
                    <span className="truncate font-mono">{stripPrefix(c.address)}</span>
                    {c.flag && <span className="shrink-0 rounded bg-warning-soft px-1 text-warning">{FLAG_LABELS[c.flag] ?? c.flag}</span>}
                    {i === chosen && <span className="shrink-0 rounded bg-success-soft px-1">将采用</span>}
                  </li>
                ))}
              </ol>
            )}
            {list.length > 0 && chosen < 0 && <div className="mt-1 text-danger">按当前设置没有匹配的地址,任务会报错且不更新记录</div>}
          </div>
        )
      })}
    </div>
  )
}
