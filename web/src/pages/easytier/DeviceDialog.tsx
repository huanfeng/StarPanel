import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Copy, Download } from 'lucide-react'
import { useEffect, useState } from 'react'
import { toast } from 'sonner'
import { Button, DISCARD_CONFIRM, Dialog, Field, Input, Select, Textarea, copyText, useConfirm } from '@star/ui'
import { Check } from '../../components/common'
import { api } from '../../lib/api'
import { DEVICE_KINDS, configPath, toLines, type DeviceConfig, type DeviceInfo, type DeviceKind, type EasytierConfig } from '../../lib/easytier'

const EMPTY = { hostname: '', kind: 'client' as DeviceKind, entries: '', auto: false, ipv4: '', networks: '' }

async function copy(text: string, label: string) {
  if (await copyText(text)) toast.success(`已复制${label}`)
  else toast.error('无法写入剪贴板,可选中后手动复制')
}

function saveFile(name: string, content: string) {
  const url = URL.createObjectURL(new Blob([content], { type: 'text/plain;charset=utf-8' }))
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

/** 为已有网络添加设备:填写设备信息后生成可直接使用的配置。 */
export function DeviceDialog({ config, onClose }: { config: EasytierConfig; onClose: () => void }) {
  const qc = useQueryClient()
  const key = ['easytier-devices', config.id]
  const path = `${configPath(config.id)}/devices`
  const q = useQuery({ queryKey: key, queryFn: () => api<DeviceInfo>(path), refetchOnWindowFocus: false, gcTime: 0 })
  const [initial, setInitial] = useState(EMPTY)
  const [d, setD] = useState(EMPTY)
  const [ready, setReady] = useState(false)
  const [result, setResult] = useState<DeviceConfig | null>(null)
  const [error, setError] = useState('')
  const { confirm: ask, confirmNode } = useConfirm()
  const set = (patch: Partial<typeof d>) => {
    setD((s) => ({ ...s, ...patch }))
    setError('')
  }
  function prefill(info: DeviceInfo) {
    const next = { ...EMPTY, entries: info.entries.join('\n'), ipv4: info.ipv4, auto: !info.ipv4 }
    setInitial(next)
    setD(next)
    setReady(true)
  }
  // 只在首次读取时预填,之后的刷新不覆盖正在填写的内容
  useEffect(() => {
    if (q.data && !ready) prefill(q.data)
  }, [q.data, ready])
  const dirty = !result && JSON.stringify(d) !== JSON.stringify(initial)
  const create = useMutation({
    mutationFn: () =>
      api<DeviceConfig>(path, {
        method: 'POST',
        body: {
          hostname: d.hostname,
          kind: d.kind,
          ipv4: d.auto ? '' : d.ipv4,
          entries: toLines(d.entries),
          proxy_networks: d.kind === 'site' ? toLines(d.networks) : [],
        },
      }),
    onSuccess: (r) => {
      setResult(r)
      void q.refetch()
    },
    onError: (e: Error) => setError(e.message),
  })
  const remove = useMutation({
    mutationFn: (hostname: string) => api(`${path}/${encodeURIComponent(hostname)}`, { method: 'DELETE' }),
    onSuccess: () => toast.success('已移除记录'),
    onError: (e: Error) => toast.error(e.message),
    onSettled: () => qc.invalidateQueries({ queryKey: key }),
  })
  async function confirmRemove(hostname: string) {
    const ok = await ask({
      title: '移除设备记录',
      body: `将移除「${hostname}」的记录,它的虚拟 IP 可以分配给别的设备。这台设备仍持有网络密钥,要阻止它加入,需要更换所有节点的密钥。`,
      confirmLabel: '移除记录',
      danger: true,
    })
    if (ok) remove.mutate(hostname)
  }
  async function cancel() {
    if (dirty && !(await ask(DISCARD_CONFIRM))) return
    onClose()
  }
  function submit() {
    if (!d.hostname.trim()) return setError('请填写设备名。')
    if (!d.auto && !d.ipv4.trim()) return setError('请填写虚拟 IP,或选择自动分配。')
    create.mutate()
  }
  const devices = q.data?.devices ?? []
  return (
    <Dialog
      open
      onOpenChange={(o) => !o && onClose()}
      title="添加设备"
      description={config.name}
      className="max-w-2xl"
      dirty={dirty}
      busy={create.isPending}
      footer={
        result ? (
          <>
            <Button
              onClick={() => {
                if (q.data) prefill(q.data)
                setResult(null)
              }}
              disabled={q.isFetching}
            >
              再添加一台
            </Button>
            <Button variant="primary" onClick={onClose}>
              完成
            </Button>
          </>
        ) : (
          <>
            {error && (
              <p className="mr-auto min-w-0 break-words text-sm text-danger" role="alert">
                {error}
              </p>
            )}
            <Button onClick={() => void cancel()} disabled={create.isPending}>
              取消
            </Button>
            <Button variant="primary" type="submit" form="easytier-device" loading={create.isPending} disabled={!ready || create.isPending}>
              生成配置
            </Button>
          </>
        )
      }
    >
      {result ? (
        <Result result={result} kind={d.kind} />
      ) : (
        <form
          id="easytier-device"
          noValidate
          className="grid gap-4"
          onSubmit={(e) => {
            e.preventDefault()
            submit()
          }}
        >
          {q.error && (
            <p className="text-sm text-danger" role="alert">
              {q.error.message}
            </p>
          )}
          <Field label="设备名" required hint="每台设备不同,用来在节点列表中辨认。">
            <Input
              value={d.hostname}
              onChange={(e) => set({ hostname: e.target.value })}
              placeholder="例如 laptop"
              maxLength={63}
              spellCheck={false}
              autoCapitalize="off"
            />
          </Field>
          <Field label="设备类型" hint={DEVICE_KINDS[d.kind].hint}>
            <Select
              value={d.kind}
              onValueChange={(v) => set({ kind: v as DeviceKind })}
              options={Object.entries(DEVICE_KINDS).map(([value, k]) => ({ value, label: k.label }))}
            />
          </Field>
          {d.kind === 'site' && (
            <Field label="那里的内网网段" required hint="每行一个,不能和现有节点的内网网段重复。">
              <Textarea value={d.networks} onChange={(e) => set({ networks: e.target.value })} rows={2} placeholder="192.168.3.0/24" spellCheck={false} />
            </Field>
          )}
          <Field label="入口地址" required hint="每行一个,新设备通过它加入网络,必须是新设备能访问到的地址。只需填写一次,下次会自动带出。">
            <Textarea
              value={d.entries}
              onChange={(e) => set({ entries: e.target.value })}
              rows={2}
              placeholder="tcp://vps.example.com:11010"
              spellCheck={false}
              autoCapitalize="off"
            />
          </Field>
          <Check checked={d.auto} onChange={(auto) => set({ auto })}>
            自动分配虚拟 IP
          </Check>
          {!d.auto && (
            <Field label="虚拟 IP" hint="已选好一个空闲地址,一般不用修改。">
              <Input value={d.ipv4} onChange={(e) => set({ ipv4: e.target.value })} placeholder="10.126.126.2/24" spellCheck={false} />
            </Field>
          )}
          {devices.length > 0 && (
            <div className="grid gap-2">
              <h3 className="text-sm font-medium">已生成过的设备</h3>
              <ul className="divide-y divide-border rounded-xl border border-border">
                {devices.map((v) => (
                  <li key={v.hostname} className="flex items-center gap-2 px-3 py-2 text-sm">
                    <div className="min-w-0 flex-1">
                      <p className="truncate">{v.hostname}</p>
                      <p className="break-words text-xs text-muted">
                        {[DEVICE_KINDS[v.kind]?.label, v.ipv4 || '自动分配', v.proxy_networks.join('、')].filter(Boolean).join(' · ')}
                      </p>
                    </div>
                    <Button
                      type="button"
                      size="sm"
                      aria-label={`重新生成「${v.hostname}」`}
                      onClick={() => set({ hostname: v.hostname, kind: v.kind, ipv4: v.ipv4 || d.ipv4, auto: !v.ipv4, networks: v.proxy_networks.join('\n') })}
                    >
                      填入
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      className="text-danger"
                      disabled={remove.isPending}
                      aria-label={`移除「${v.hostname}」的记录`}
                      onClick={() => void confirmRemove(v.hostname)}
                    >
                      移除
                    </Button>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </form>
      )}
      {confirmNode}
    </Dialog>
  )
}

function Result({ result: { form: f, toml, compose }, kind }: { result: DeviceConfig; kind: DeviceKind }) {
  const [format, setFormat] = useState(kind === 'client' ? 'values' : 'compose')
  const [secrets, setSecrets] = useState(false)
  const hide = (text: string) => (secrets || !f.network_secret ? text : text.replaceAll(f.network_secret, '••••••••'))
  const values: [string, string][] = [
    ['网络名', f.network_name],
    ['网络密钥', f.network_secret],
    ['对等节点', f.peers.join('\n')],
    ['主机名', f.hostname],
    ['虚拟 IP', f.dhcp ? '自动分配(DHCP)' : f.ipv4],
  ]
  const text = format === 'compose' ? compose : toml
  return (
    <div className="grid gap-4">
      <Field
        label="使用方式"
        hint={
          format === 'values'
            ? '在新设备上安装 EasyTier 客户端,新建网络后逐项填写,再点运行。'
            : format === 'compose'
              ? '保存为 compose.yaml,在新设备上执行 docker compose up -d。需要 Docker Compose 2.23.1 或更新版本。'
              : '供 easytier-core -c 使用,也可以在另一个 StarPanel 中选择「导入配置」。自行运行时请加上 --rpc-portal 127.0.0.1:15888。'
        }
      >
        <Select
          value={format}
          onValueChange={setFormat}
          options={[
            { value: 'values', label: '在客户端中填写' },
            { value: 'compose', label: 'Docker Compose' },
            { value: 'toml', label: 'EasyTier 配置(TOML)' },
          ]}
        />
      </Field>
      <Check checked={secrets} onChange={setSecrets}>
        显示密钥
      </Check>
      {format === 'values' ? (
        <ul className="divide-y divide-border rounded-xl border border-border">
          {values.map(([label, value]) => (
            <li key={label} className="flex items-center gap-3 px-3 py-2 text-sm">
              <span className="w-20 shrink-0 text-muted">{label}</span>
              <span className="min-w-0 flex-1 whitespace-pre-line break-all font-mono text-[13px]">{hide(value) || '无'}</span>
              <Button size="sm" variant="ghost" onClick={() => void copy(value, label)} aria-label={`复制${label}`}>
                <Copy className="size-4" />
              </Button>
            </li>
          ))}
        </ul>
      ) : (
        <>
          <pre className="max-h-[40vh] overflow-auto whitespace-pre-wrap break-all rounded-lg bg-surface-2 p-3 font-mono text-[12px] leading-relaxed">
            {hide(text)}
          </pre>
          <div className="flex flex-wrap gap-2">
            <Button onClick={() => void copy(text, '配置')}>
              <Copy className="size-4" />
              复制
            </Button>
            <Button onClick={() => saveFile(format === 'compose' ? 'compose.yaml' : `${f.hostname}.toml`, text)}>
              <Download className="size-4" />
              下载文件
            </Button>
          </div>
        </>
      )}
      <p className="text-xs text-muted">复制和下载的内容包含真实密钥,拿到它的人可以加入网络,请通过可信的方式发送。</p>
      {kind === 'site' && (
        <p className="text-xs text-muted">
          要让两边内网的其他设备互访,还需要在两边路由器上添加静态路由,并在运行 EasyTier 的主机上放行转发,步骤见 README「虚拟网卡」。
        </p>
      )}
    </div>
  )
}
