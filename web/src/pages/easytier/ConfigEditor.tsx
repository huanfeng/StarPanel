import { useMutation } from '@tanstack/react-query'
import { FileUp } from 'lucide-react'
import { useMemo, useRef, useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Button, DISCARD_CONFIRM, Dialog, Field, Input, Select, Textarea, useConfirm } from '@star/ui'
import { Check } from '../../components/common'
import { Tabs } from '../../components/Tabs'
import { api } from '../../lib/api'
import { EMPTY_FORM, configPath, randomSecret, toLines, type EasytierForm, type EasytierSource } from '../../lib/easytier'
import { formatClock } from '../../lib/format'

export interface EditorSeed {
  id?: string
  enabled?: boolean
  source?: EasytierSource
}
type Mode = 'form' | 'toml'
type ListKey = 'peers' | 'listeners' | 'proxy_networks' | 'port_forwards'
const LIST_KEYS: ListKey[] = ['peers', 'listeners', 'proxy_networks', 'port_forwards']
type Draft = Omit<EasytierForm, ListKey> & Record<ListKey, string>

const toDraft = (f: EasytierForm): Draft => ({ ...f, ...(Object.fromEntries(LIST_KEYS.map((k) => [k, (f[k] ?? []).join('\n')])) as Record<ListKey, string>) })
const toForm = (d: Draft): EasytierForm => ({ ...d, ...(Object.fromEntries(LIST_KEYS.map((k) => [k, toLines(d[k])])) as Record<ListKey, string[]>) })

export function ConfigEditor({
  open,
  onOpenChange,
  seed,
  tunError,
  onSaved,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  seed: EditorSeed
  tunError?: string
  onSaved: () => void
}) {
  const { id, source } = seed
  const [initial] = useState(() => ({ name: source?.name ?? '', mode: 'form' as Mode, toml: source?.toml ?? '', draft: toDraft(source?.form ?? EMPTY_FORM) }))
  const [d, setD] = useState(initial)
  const [error, setError] = useState('')
  const [showSecret, setShowSecret] = useState(false)
  const file = useRef<HTMLInputElement>(null)
  const { confirm: ask, confirmNode } = useConfirm()
  const dirty = useMemo(() => JSON.stringify({ ...d, mode: '' }) !== JSON.stringify({ ...initial, mode: '' }), [d, initial])
  const set = (patch: Partial<Draft>) => setD((s) => ({ ...s, draft: { ...s.draft, ...patch } }))
  // 表单为空的新配置切到源码时不生成内容,方便直接粘贴
  const untouched = !d.toml && JSON.stringify(d.draft) === JSON.stringify(toDraft(EMPTY_FORM))
  const payload = () => (d.mode === 'form' ? { toml: d.toml, form: toForm(d.draft) } : { toml: d.toml })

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
    mutationFn: () =>
      api(id ? configPath(id) : '/api/easytier/configs', {
        method: id ? 'PUT' : 'POST',
        body: { name: d.name, ...(id && { rev: source?.rev ?? 0 }), ...payload() },
        timeout: 30000,
      }),
    onSuccess: () => {
      toast.success('已保存配置')
      onSaved()
      onOpenChange(false)
    },
    onError: (e: Error) => setError(e.message),
  })
  const busy = save.isPending || convert.isPending

  async function submit(e: FormEvent) {
    e.preventDefault()
    if (!d.name.trim()) return setError('请填写名称。')
    if (d.mode === 'form' && !d.draft.network_name.trim()) return setError('请填写网络名。')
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
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={id ? '编辑配置' : '新建配置'}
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
          <Button variant="primary" type="submit" form="easytier-form" loading={save.isPending} disabled={busy}>
            保存配置
          </Button>
        </>
      }
    >
      <form id="easytier-form" onSubmit={(e) => void submit(e)} noValidate className="grid gap-4">
        <Field label="名称" required>
          <Input value={d.name} onChange={(e) => setD({ ...d, name: e.target.value })} maxLength={40} placeholder="例如 办公室到家里" />
        </Field>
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
              <Field label="网络名" required hint="同一网络的所有节点必须一致。">
                <Input value={d.draft.network_name} onChange={(e) => set({ network_name: e.target.value })} spellCheck={false} autoCapitalize="off" />
              </Field>
              <Field label="主机名" hint="显示给其他节点,留空使用系统主机名。">
                <Input value={d.draft.hostname} onChange={(e) => set({ hostname: e.target.value })} spellCheck={false} autoCapitalize="off" />
              </Field>
            </div>
            <Field label="网络密钥" hint="同一网络的所有节点必须一致,知道它的人可以加入网络。">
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
            </div>
            {list('peers', '对等节点', '每行一个,至少填一个能连上的节点;本机作为入口等待连接时可以留空。', 'tcp://vps.example.com:11010')}
            {list('listeners', '监听地址', '每行一个,供其他节点连接本机。只主动连接别人时可以留空。', 'tcp://0.0.0.0:11010\nudp://0.0.0.0:11010')}
            <Check checked={d.draft.dhcp} onChange={(v) => set({ dhcp: v })}>
              自动分配虚拟 IP
            </Check>
            {!d.draft.dhcp && (
              <Field label="虚拟 IP" hint="需要稳定地址时使用,不能和其他节点重复。">
                <Input value={d.draft.ipv4} onChange={(e) => set({ ipv4: e.target.value })} placeholder="10.126.126.1/24" spellCheck={false} />
              </Field>
            )}
            {list('proxy_networks', '共享网段', '每行一个。其他节点可以通过本机访问这些网段。', '192.168.1.0/24')}
            <Check checked={d.draft.no_tun} onChange={(v) => set({ no_tun: v })}>
              免虚拟网卡
            </Check>
            <p className="-mt-2 text-xs text-muted">
              不需要特殊权限,其他节点可以访问本机和共享网段,但本机要通过下面的端口转发访问对方。
              {tunError && !d.draft.no_tun && ` 目前不能在本机以虚拟网卡方式运行:${tunError}。`}
            </p>
            {list('port_forwards', '端口转发', '每行一个,格式为 协议://本机监听地址/目标虚拟 IP。', 'tcp://0.0.0.0:8080/10.126.126.2:80')}
            <Check checked={d.draft.private_mode} onChange={(v) => set({ private_mode: v })}>
              私有模式
            </Check>
            <p className="-mt-2 text-xs text-muted">拒绝为其他网络中转流量。监听端口能从公网访问时(如 VPS)建议开启。</p>
            {d.toml.includes('#') && <p className="text-xs text-warning">在表单中修改并保存后,源码里的注释会丢失;其他字段会保留。</p>}
          </>
        )}
      </form>
      {confirmNode}
    </Dialog>
  )
}
