import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Plus } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { Button, Card, DISCARD_CONFIRM, Dialog, Field, Input, Select, useConfirm } from '@star/ui'
import { EmptyState } from '../components/common'
import { useProxies } from '../components/ProxySelect'
import { api } from '../lib/api'
import { SCHEMES, proxyPayload, schemeLabel, type OutboundProxy } from '../lib/outbound'

const proxyPath = (id: string) => `/api/proxies/${encodeURIComponent(id)}`

export function ProxySettings() {
  const qc = useQueryClient()
  const q = useProxies()
  const [editor, setEditor] = useState<{ key: number; open: boolean; proxy?: OutboundProxy }>({ key: 0, open: false })
  const { confirm: ask, confirmNode } = useConfirm()
  const refresh = () => qc.invalidateQueries({ queryKey: ['proxies'] })
  const openEditor = (proxy?: OutboundProxy) => setEditor((e) => ({ key: e.key + 1, open: true, proxy }))
  const test = useMutation({
    mutationFn: ({ id, name, scheme, address, username }: OutboundProxy) =>
      api<{ elapsed_ms: number }>('/api/proxies/test', { method: 'POST', body: { id, name, scheme, address, username } }),
    onSuccess: (r, p) => toast.success(`「${p.name}」可以访问 GitHub,用时 ${r.elapsed_ms} 毫秒`),
    onError: (e: Error) => toast.error(e.message),
  })
  const remove = useMutation({
    mutationFn: (id: string) => api(proxyPath(id), { method: 'DELETE' }),
    onSuccess: () => toast.success('已删除代理'),
    onSettled: () => refresh(),
    onError: (e: Error) => toast.error(e.message),
  })
  async function confirmRemove(p: OutboundProxy) {
    const ok = await ask({
      title: '删除代理',
      body: `将删除「${p.name}」。选用了它的功能不会改为直连,下次下载时需要重新选择。`,
      confirmLabel: '删除代理',
      danger: true,
    })
    if (ok) remove.mutate(p.id)
  }
  const proxies = q.data?.proxies ?? []
  return (
    <div className="grid gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="min-w-0 flex-1 basis-60 text-sm text-muted">
          用于下载 EasyTier 程序和 STUN 在线列表,在对应页面选择后才会使用。不影响穿透、反向代理和组网流量。
        </p>
        <Button variant="primary" onClick={() => openEditor()}>
          <Plus className="size-4" />
          添加代理
        </Button>
      </div>
      <Card className="divide-y divide-border">
        {proxies.map((p) => (
          <div key={p.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
            <div className="min-w-0 flex-1 basis-48">
              <p className="truncate font-medium">{p.name}</p>
              <p className="break-all text-sm text-muted">
                {schemeLabel(p.scheme)} · {p.address}
                {p.username && ` · 账号 ${p.username}`}
              </p>
            </div>
            <div className="flex gap-2">
              <Button
                size="sm"
                onClick={() => test.mutate(p)}
                loading={test.isPending && test.variables.id === p.id}
                disabled={test.isPending}
                aria-label={`测试「${p.name}」`}
              >
                测试
              </Button>
              <Button size="sm" onClick={() => openEditor(p)} aria-label={`编辑「${p.name}」`}>
                编辑
              </Button>
              <Button
                size="sm"
                variant="ghost"
                className="text-danger"
                disabled={remove.isPending}
                onClick={() => void confirmRemove(p)}
                aria-label={`删除「${p.name}」`}
              >
                删除
              </Button>
            </div>
          </div>
        ))}
        {proxies.length === 0 && (
          <EmptyState
            title={q.isError ? '读取代理失败' : q.data ? '还没有代理' : '正在读取…'}
            desc={q.isError ? q.error.message : q.data ? '能直接访问 GitHub 时不需要添加。' : undefined}
            action={q.isError ? <Button onClick={() => void q.refetch()}>重新加载</Button> : undefined}
          />
        )}
      </Card>
      {editor.key > 0 && (
        <ProxyEditor
          key={editor.key}
          open={editor.open}
          proxy={editor.proxy}
          onOpenChange={(open) => setEditor((e) => ({ ...e, open }))}
          onSaved={() => void refresh()}
        />
      )}
      {confirmNode}
    </div>
  )
}

function ProxyEditor({
  open,
  proxy,
  onOpenChange,
  onSaved,
}: {
  open: boolean
  proxy?: OutboundProxy
  onOpenChange: (open: boolean) => void
  onSaved: () => void
}) {
  const [initial] = useState({
    name: proxy?.name ?? '',
    scheme: proxy?.scheme ?? 'http',
    address: proxy?.address ?? '',
    username: proxy?.username ?? '',
    password: '',
  })
  const [d, setD] = useState(initial)
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null)
  const { confirm: ask, confirmNode } = useConfirm()
  const dirty = JSON.stringify(d) !== JSON.stringify(initial)
  const set = (patch: Partial<typeof d>) => {
    setD((s) => ({ ...s, ...patch }))
    setMessage(null)
  }
  const passwordSet = proxy?.password_set ?? false
  const fail = (e: Error) => setMessage({ ok: false, text: e.message })
  const save = useMutation({
    mutationFn: () => api(proxy ? proxyPath(proxy.id) : '/api/proxies', { method: proxy ? 'PUT' : 'POST', body: proxyPayload(d, passwordSet) }),
    onSuccess: () => {
      toast.success('已保存代理')
      onSaved()
      onOpenChange(false)
    },
    onError: fail,
  })
  const test = useMutation({
    mutationFn: () =>
      api<{ elapsed_ms: number }>('/api/proxies/test', {
        method: 'POST',
        body: { ...proxyPayload(d, passwordSet), name: d.name || '测试', ...(proxy ? { id: proxy.id } : {}) },
      }),
    onSuccess: (r) => setMessage({ ok: true, text: `可以访问 GitHub,用时 ${r.elapsed_ms} 毫秒` }),
    onError: fail,
  })
  const busy = save.isPending || test.isPending
  async function cancel() {
    if (dirty && !(await ask(DISCARD_CONFIRM))) return
    onOpenChange(false)
  }
  return (
    <>
      <Dialog
        open={open}
        onOpenChange={onOpenChange}
        title={proxy ? '编辑代理' : '添加代理'}
        dirty={dirty}
        busy={busy}
        footer={
          <>
            <Button className="mr-auto" onClick={() => test.mutate()} loading={test.isPending} disabled={busy || !d.address.trim()}>
              测试连接
            </Button>
            <Button onClick={() => void cancel()} disabled={busy}>
              取消
            </Button>
            <Button variant="primary" onClick={() => save.mutate()} loading={save.isPending} disabled={busy || !dirty}>
              保存
            </Button>
          </>
        }
      >
        <div className="grid gap-4">
          <Field label="名称">
            <Input value={d.name} maxLength={40} onChange={(e) => set({ name: e.target.value })} placeholder="例如:家里的代理" />
          </Field>
          <Field label="类型">
            <Select value={d.scheme} onValueChange={(scheme) => set({ scheme })} options={SCHEMES} />
          </Field>
          <Field label="地址" hint="填写「主机:端口」。在容器中运行时,127.0.0.1 不一定指向宿主机,建议填局域网地址。">
            <Input value={d.address} onChange={(e) => set({ address: e.target.value })} placeholder="192.168.1.2:7890" spellCheck={false} autoComplete="off" />
          </Field>
          <Field label="账号" hint="代理不需要登录时留空。">
            <Input value={d.username} onChange={(e) => set({ username: e.target.value })} spellCheck={false} autoComplete="off" />
          </Field>
          {d.username && (
            <Field label="密码" hint={passwordSet ? '留空则保留原密码;修改类型或地址时需要重新填写。' : undefined}>
              <Input type="password" value={d.password} onChange={(e) => set({ password: e.target.value })} autoComplete="new-password" />
            </Field>
          )}
          {message && (
            <p className={`break-words text-sm ${message.ok ? 'text-success' : 'text-danger'}`} role={message.ok ? 'status' : 'alert'}>
              {message.text}
            </p>
          )}
        </div>
      </Dialog>
      {confirmNode}
    </>
  )
}
