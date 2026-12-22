import { useMutation } from '@tanstack/react-query'
import { ChevronRight, FileUp, LogIn, Plus } from 'lucide-react'
import { useMemo, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { toast } from 'sonner'
import { Button, DISCARD_CONFIRM, Dialog, Field, Input, Select, Textarea, useConfirm } from '@star/ui'
import { Check } from '../../components/common'
import { Tabs } from '../../components/Tabs'
import { api } from '../../lib/api'
import {
  ADVANCED_KEYS,
  EMPTY_FORM,
  MORE_KEYS,
  configPath,
  countSet,
  randomSecret,
  startForm,
  toLines,
  type EasytierConfig,
  type EasytierForm,
  type EasytierSource,
  type Purpose,
} from '../../lib/easytier'
import { formatClock } from '../../lib/format'

export interface EditorSeed {
  id?: string
  enabled?: boolean
  source?: EasytierSource
}
type Mode = 'form' | 'toml'
type ListKey = 'peers' | 'listeners' | 'proxy_networks' | 'port_forwards' | 'manual_routes' | 'exit_nodes'
const LIST_KEYS: ListKey[] = ['peers', 'listeners', 'proxy_networks', 'port_forwards', 'manual_routes', 'exit_nodes']
type Draft = Omit<EasytierForm, ListKey> & Record<ListKey, string>

const toDraft = (f: EasytierForm): Draft => ({ ...f, ...(Object.fromEntries(LIST_KEYS.map((k) => [k, (f[k] ?? []).join('\n')])) as Record<ListKey, string>) })
const toForm = (d: Draft): EasytierForm => ({ ...d, ...(Object.fromEntries(LIST_KEYS.map((k) => [k, toLines(d[k])])) as Record<ListKey, string[]>) })

const PURPOSES: { value: Purpose; icon: ReactNode; title: string; desc: string }[] = [
  { value: 'create', icon: <Plus className="size-5" />, title: '创建新网络', desc: '还没有组网,从这台主机开始。自动生成密钥,之后再添加其他设备。' },
  { value: 'join', icon: <LogIn className="size-5" />, title: '加入已有网络', desc: '已经有其他节点,需要它的网络名、网络密钥和一个入口地址。' },
  { value: 'import', icon: <FileUp className="size-5" />, title: '导入配置', desc: '已有 EasyTier 的 TOML 配置文件,粘贴或选择文件。' },
]
const PROTOCOLS = [{ value: 'default', label: '默认(TCP)' }, ...['tcp', 'udp', 'quic', 'wg', 'ws', 'wss'].map((v) => ({ value: v, label: v.toUpperCase() }))]

function Section({ title, count, children }: { title: string; count: number; children: ReactNode }) {
  return (
    <details className="group rounded-xl border border-border">
      <summary className="flex cursor-pointer list-none items-center gap-2 px-4 py-3 text-sm font-medium [&::-webkit-details-marker]:hidden">
        <ChevronRight className="size-4 text-muted transition-transform group-open:rotate-90" />
        {title}
        {count > 0 && <span className="font-normal text-muted">已设置 {count} 项</span>}
      </summary>
      <div className="grid gap-4 border-t border-border p-4">{children}</div>
    </details>
  )
}

export function ConfigEditor({
  open,
  onOpenChange,
  seed,
  tunError,
  installed,
  onSaved,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  seed: EditorSeed
  tunError?: string
  installed: boolean
  onSaved: () => void
}) {
  const { id, source } = seed
  const [purpose, setPurpose] = useState<Purpose | null>(null)
  const [start, setStart] = useState(true)
  const choosing = !source && !purpose
  const [initial, setInitial] = useState(() => ({
    name: source?.name ?? '',
    mode: 'form' as Mode,
    toml: source?.toml ?? '',
    draft: toDraft(source?.form ?? EMPTY_FORM),
  }))
  const [d, setD] = useState(initial)
  const [error, setError] = useState('')
  const [showSecret, setShowSecret] = useState(false)
  const file = useRef<HTMLInputElement>(null)
  const { confirm: ask, confirmNode } = useConfirm()
  const dirty = useMemo(() => JSON.stringify({ ...d, mode: '' }) !== JSON.stringify({ ...initial, mode: '' }), [d, initial])
  const set = (patch: Partial<Draft>) => setD((s) => ({ ...s, draft: { ...s.draft, ...patch } }))
  // 表单为空的新配置切到源码时不生成内容,方便直接粘贴
  const untouched = !d.toml && JSON.stringify(d.draft) === JSON.stringify(initial.draft) && purpose !== 'create'
  const payload = () => (d.mode === 'form' ? { toml: d.toml, form: toForm(d.draft) } : { toml: d.toml })

  function choose(next: Purpose) {
    const state = { name: '', mode: (next === 'import' ? 'toml' : 'form') as Mode, toml: '', draft: toDraft(startForm(next, !tunError)) }
    setPurpose(next)
    setInitial(state)
    setD(state)
    setError('')
  }
  async function back() {
    if (dirty && !(await ask(DISCARD_CONFIRM))) return
    setPurpose(null)
    setD(initial)
    setError('')
  }

  const convert = useMutation({
    mutationFn: async (mode: Mode) => {
      if (untouched) return { mode, toml: '', draft: d.draft }
      const r = await api<{ toml: string; form: EasytierForm }>('/api/easytier/convert', { method: 'POST', body: payload() })
      return { mode, toml: r.toml, draft: toDraft(r.form) }
    },
    onSuccess: (next) => {
      setError('')
      setD((s) => ({ ...s, ...next }))
    },
    onError: (e: Error) => setError(e.message),
  })
  const save = useMutation({
    mutationFn: async () => {
      const saved = await api<EasytierConfig>(id ? configPath(id) : '/api/easytier/configs', {
        method: id ? 'PUT' : 'POST',
        // 新建时没有填名称就用网络名
        body: { name: d.name.trim() || d.draft.network_name.trim().slice(0, 40) || '未命名网络', ...(id && { rev: source?.rev ?? 0 }), ...payload() },
        timeout: 30000,
      })
      if (id || !installed || !start) return '已保存配置'
      // 配置已经保存,启动失败不能让用户重复提交
      try {
        await api(configPath(saved.id), { method: 'PATCH', body: { enabled: true } })
        return '已保存并启动'
      } catch (e) {
        toast.error(`配置已保存,但没有启动:${(e as Error).message}`)
        return ''
      }
    },
    onSuccess: (message) => {
      if (message) toast.success(message)
      onSaved()
      onOpenChange(false)
    },
    onError: (e: Error) => setError(e.message),
  })
  const busy = save.isPending || convert.isPending

  async function submit(e: FormEvent) {
    e.preventDefault()
    if (choosing) return
    if (id && !d.name.trim()) return setError('请填写名称。')
    if (d.mode === 'form' && !d.draft.network_name.trim()) return setError('请填写网络名。')
    if (d.mode === 'form' && purpose === 'join' && !toLines(d.draft.peers).length) return setError('请填写至少一个入口地址。')
    if (d.mode === 'toml' && !d.toml.trim()) return setError('请粘贴配置内容或选择文件。')
    setError('')
    if (id && seed.enabled && dirty) {
      const ok = await ask({ title: '保存并重启组网', body: '该配置正在使用。内容有变化时会重启,通过它访问的其他网络会短暂断开。', confirmLabel: '保存' })
      if (!ok) return
    }
    save.mutate()
  }
  async function cancel() {
    if (busy) return
    if (dirty && !(await ask(DISCARD_CONFIRM))) return
    onOpenChange(false)
  }
  async function importFile(f: File) {
    if (f.size > 128 * 1024) return setError('文件过大,不像是 EasyTier 配置。')
    const toml = await f.text()
    setError('')
    setD((s) => ({ ...s, mode: 'toml', toml, name: s.name || f.name.replace(/\.[^.]+$/, '').slice(0, 40) }))
  }
  function restore(index: string) {
    const revision = source?.history[Number(index)]
    if (!revision) return
    setError('')
    setD((s) => ({ ...s, mode: 'toml', toml: revision.toml }))
    toast.info('已载入历史版本,保存后生效')
  }

  const list = (key: ListKey, label: string, hint: string, placeholder: string) => (
    <Field label={label} hint={hint}>
      <Textarea
        value={d.draft[key]}
        onChange={(e) => set({ [key]: e.target.value })}
        rows={2}
        spellCheck={false}
        autoCapitalize="off"
        placeholder={placeholder}
      />
    </Field>
  )
  const check = (key: 'no_tun' | 'private_mode' | (typeof ADVANCED_KEYS)[number], label: string, hint: string) => (
    <div className="grid gap-1">
      <Check checked={!!d.draft[key]} onChange={(v) => set({ [key]: v })}>
        {label}
      </Check>
      {hint && <p className="pl-6 text-xs text-muted">{hint}</p>}
    </div>
  )
  const input = (key: 'vpn_listen' | 'vpn_cidr' | 'socks5' | 'dev_name', placeholder: string) => (
    <Input value={d.draft[key]} onChange={(e) => set({ [key]: e.target.value })} placeholder={placeholder} spellCheck={false} autoCapitalize="off" />
  )
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={id ? '编辑配置' : purpose ? PURPOSES.find((p) => p.value === purpose)!.title : source ? '复制配置' : '新建配置'}
      dirty={dirty}
      busy={busy}
      className="max-w-2xl"
      footer={
        <>
          {error && (
            <p className="mr-auto min-w-0 break-words text-sm text-danger" role="alert">
              {error}
            </p>
          )}
          <Button onClick={() => void cancel()} disabled={busy}>
            取消
          </Button>
          {!choosing && (
            <Button variant="primary" type="submit" form="easytier-form" loading={save.isPending} disabled={busy}>
              {!id && installed && start ? '保存并启动' : '保存配置'}
            </Button>
          )}
        </>
      }
    >
      {choosing && (
        <div className="grid gap-3">
          {PURPOSES.map((p) => (
            <button
              key={p.value}
              type="button"
              onClick={() => choose(p.value)}
              className="flex items-start gap-3 rounded-xl border border-border p-4 text-left transition-colors hover:bg-surface-hover"
            >
              <span className="mt-0.5 shrink-0 text-accent">{p.icon}</span>
              <span className="grid gap-0.5">
                <span className="font-medium">{p.title}</span>
                <span className="text-sm text-muted">{p.desc}</span>
              </span>
            </button>
          ))}
        </div>
      )}
      <form id="easytier-form" onSubmit={(e) => void submit(e)} noValidate className="grid gap-4" hidden={choosing}>
        {purpose && (
          <button type="button" onClick={() => void back()} disabled={busy} className="justify-self-start text-sm text-accent hover:underline">
            重新选择用途
          </button>
        )}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Tabs
            id="easytier-editor"
            value={d.mode}
            onChange={(m) => m !== d.mode && !busy && convert.mutate(m)}
            items={[
              { value: 'form', label: '表单' },
              { value: 'toml', label: '源码' },
            ]}
          />
          <Button type="button" size="sm" onClick={() => file.current?.click()} disabled={busy}>
            <FileUp className="size-4" />
            从文件导入
          </Button>
          <input
            ref={file}
            type="file"
            className="hidden"
            aria-label="选择 EasyTier 配置文件"
            onChange={(e) => {
              const f = e.target.files?.[0]
              e.target.value = ''
              if (f) void importFile(f)
            }}
          />
        </div>
        {(source?.history.length ?? 0) > 0 && (
          <Field label="历史版本" hint="选择后载入到源码,确认无误再保存。">
            <Select
              value=""
              onValueChange={restore}
              placeholder="选择要恢复的版本"
              options={source!.history.map((h, i) => ({ value: String(i), label: formatClock(h.at) }))}
            />
          </Field>
        )}
        {d.mode === 'toml' ? (
          <Field label="TOML 配置" hint="可以直接粘贴现有的 EasyTier 配置。保存时会检查,安装程序后还会用官方程序校验。">
            <Textarea
              value={d.toml}
              onChange={(e) => setD({ ...d, toml: e.target.value })}
              rows={18}
              spellCheck={false}
              autoCapitalize="off"
              className="font-mono text-[12px]"
            />
          </Field>
        ) : (
          <>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="网络名" required hint={purpose === 'create' ? '自己取一个,其他设备要填相同的。' : '同一网络的所有节点必须一致。'}>
                <Input value={d.draft.network_name} onChange={(e) => set({ network_name: e.target.value })} spellCheck={false} autoCapitalize="off" />
              </Field>
              <Field label="本机名称" hint="显示给其他节点,留空使用系统主机名。">
                <Input value={d.draft.hostname} onChange={(e) => set({ hostname: e.target.value })} spellCheck={false} autoCapitalize="off" />
              </Field>
            </div>
            <Field
              label="网络密钥"
              hint={purpose === 'create' ? '已自动生成。添加设备时会一并带上,不用记住。' : '同一网络的所有节点必须一致,知道它的人可以加入网络。'}
            >
              <Input
                type={showSecret ? 'text' : 'password'}
                value={d.draft.network_secret}
                onChange={(e) => set({ network_secret: e.target.value })}
                autoComplete="new-password"
                spellCheck={false}
              />
            </Field>
            <div className="flex flex-wrap items-center gap-3">
              <Check checked={showSecret} onChange={setShowSecret}>
                显示密钥
              </Check>
              {purpose !== 'join' && (
                <Button
                  type="button"
                  size="sm"
                  onClick={() => {
                    set({ network_secret: randomSecret() })
                    setShowSecret(true)
                  }}
                >
                  生成随机密钥
                </Button>
              )}
            </div>
            {purpose !== 'create' &&
              list('peers', '入口地址(对等节点)', '每行一个。填任意一个能连上的节点即可,连上后会自动发现其他节点。', 'tcp://vps.example.com:11010')}
            <Check checked={d.draft.dhcp} onChange={(v) => set({ dhcp: v })}>
              自动分配虚拟 IP
            </Check>
            {!d.draft.dhcp && (
              <Field label="虚拟 IP" hint="本机在虚拟网络里的地址,不能和其他节点重复。常开的主机建议固定。">
                <Input value={d.draft.ipv4} onChange={(e) => set({ ipv4: e.target.value })} placeholder="10.126.126.1/24" spellCheck={false} />
              </Field>
            )}
            {tunError && (
              <p className="rounded-lg bg-warning-soft px-3 py-2 text-xs text-warning">
                {d.draft.no_tun
                  ? '本机不能创建虚拟网卡,将以「免虚拟网卡」方式运行:其他节点可以访问本机,本机要通过端口转发访问对方。'
                  : `目前不能在本机以虚拟网卡方式运行:${tunError}。`}
              </p>
            )}
            <Section title="更多选项" count={countSet(toForm(d.draft), MORE_KEYS)}>
              {list('proxy_networks', '共享网段', '每行一个。只有要让其他节点访问本机所在的内网时才填写。', '192.168.1.0/24')}
              {list(
                'listeners',
                '监听地址',
                '每行一个,供其他节点连接本机。需要作为入口时填写,只主动连接别人时可以留空。',
                'tcp://0.0.0.0:11010\nudp://0.0.0.0:11010',
              )}
              {purpose === 'create' && list('peers', '入口地址(对等节点)', '第一个节点可以留空,等其他设备来连接。', 'tcp://vps.example.com:11010')}
              {list('port_forwards', '端口转发', '每行一个,格式为 协议://本机监听地址/目标虚拟 IP。', 'tcp://0.0.0.0:8080/10.126.126.2:80')}
              {check('no_tun', '免虚拟网卡', '不需要特殊权限,其他节点可以访问本机和共享网段,但本机要通过端口转发访问对方。')}
              {check('private_mode', '私有模式', '拒绝为其他网络中转流量。监听端口能从公网访问时建议开启。')}
            </Section>
            <Section title="高级" count={countSet(toForm(d.draft), ADVANCED_KEYS)}>
              <p className="text-xs text-muted">不确定时保持默认。没有列出的选项可以在「源码」中填写。</p>
              <div className="grid gap-4 sm:grid-cols-2">
                <Field label="WireGuard 监听地址" hint="让只装了 WireGuard 的设备接入。">
                  {input('vpn_listen', '0.0.0.0:11013')}
                </Field>
                <Field label="WireGuard 客户端网段" hint="与监听地址同时填写,不能和其他网段重复。">
                  {input('vpn_cidr', '10.14.14.0/24')}
                </Field>
                <Field label="SOCKS5 监听地址" hint="通过代理访问虚拟网络,没有密码保护。">
                  {input('socks5', '127.0.0.1:1080')}
                </Field>
                <Field label="网卡名" hint="防火墙规则按网卡名匹配时需要固定。">
                  {input('dev_name', 'tun0')}
                </Field>
                <Field label="MTU" hint="留空自动。能连上但大文件卡住时可以调小。">
                  <Input
                    inputMode="numeric"
                    value={d.draft.mtu || ''}
                    onChange={(e) => set({ mtu: Number(e.target.value.replace(/\D/g, '').slice(0, 5)) })}
                    placeholder="1360"
                  />
                </Field>
                <Field label="默认协议" hint="优先使用这种协议连接其他节点。">
                  <Select
                    value={d.draft.default_protocol || 'default'}
                    onValueChange={(v) => set({ default_protocol: v === 'default' ? '' : v })}
                    options={
                      PROTOCOLS.some((o) => o.value === (d.draft.default_protocol || 'default'))
                        ? PROTOCOLS
                        : [...PROTOCOLS, { value: d.draft.default_protocol, label: d.draft.default_protocol }]
                    }
                  />
                </Field>
              </div>
              {list('manual_routes', '手动路由', '每行一个。填写后只使用这里的路由,不再自动接收其他节点共享的网段。', '192.168.3.0/24')}
              {list('exit_nodes', '出口节点', '每行一个虚拟 IP。填写后本机的全部上网流量都从该节点出去。', '10.126.126.2')}
              {check('enable_exit_node', '允许作为出口节点', '其他节点可以通过本机上网。')}
              {check('latency_first', '延迟优先', '按延迟选择路径,中转更快时不走直连。')}
              {check('disable_p2p', '关闭自动直连', '流量通过入口节点中转。')}
              {check('enable_kcp', 'KCP 加速', '丢包较多的线路上改善 TCP 速度,会多用一些流量。')}
              {check('enable_quic', 'QUIC 加速', '用途与 KCP 相同,一般选一种即可。')}
              {check('disable_ipv6', '不使用 IPv6', '')}
              {check('disable_encryption', '关闭加密', '所有节点必须一致。关闭后流量可能被中途查看,不建议使用。')}
            </Section>
            <Field label="备注名" hint={id ? '只在 StarPanel 中显示。' : '只在 StarPanel 中显示,留空使用网络名。'} required={!!id}>
              <Input value={d.name} onChange={(e) => setD({ ...d, name: e.target.value })} maxLength={40} placeholder="例如 办公室到家里" />
            </Field>
            {d.toml.includes('#') && <p className="text-xs text-warning">在表单中修改并保存后,源码里的注释会丢失;其他字段会保留。</p>}
          </>
        )}
        {d.mode === 'toml' && (
          <Field label="备注名" hint="只在 StarPanel 中显示。" required={!!id}>
            <Input value={d.name} onChange={(e) => setD({ ...d, name: e.target.value })} maxLength={40} placeholder="例如 办公室到家里" />
          </Field>
        )}
        {!id && installed && (
          <Check checked={start} onChange={setStart}>
            保存后立即启动
          </Check>
        )}
      </form>
      {confirmNode}
    </Dialog>
  )
}
