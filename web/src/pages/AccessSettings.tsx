import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Button, Card, Field, Input, useConfirm } from '@star/ui'
import { api } from '../lib/api'

interface WebPorts {
  supported: boolean
  port?: number
}

const validPort = (v: string) => /^\d+$/.test(v) && Number(v) >= 1 && Number(v) <= 65535

export function AccessSettings() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['web-ports'], queryFn: () => api<WebPorts>('/api/web-ports') })
  const [port, setPort] = useState('')
  const { confirm: ask, confirmNode } = useConfirm()
  const current = q.data?.port
  useEffect(() => {
    if (current) setPort(String(current))
  }, [current])
  const save = useMutation({
    mutationFn: () => api<WebPorts>('/api/web-ports', { method: 'PUT', body: { port: Number(port) } }),
    onSuccess: (data) => {
      toast.success('访问端口已更新')
      // 端口变了,当前页面的地址随之失效:跳到新地址(Cookie 不分端口,登录状态保留)
      if (data.port && data.port !== current) setTimeout(() => window.location.assign(`https://${location.hostname}:${data.port}/settings?tab=access`), 800)
      else qc.setQueryData(['web-ports'], data)
    },
    onError: (e: Error) => toast.error(e.message),
  })
  const changed = validPort(port) && Number(port) !== current

  async function submit(e: FormEvent) {
    e.preventDefault()
    if (!changed) return
    const ok = await ask({
      title: '修改访问端口?',
      body: `之后要用 https://${location.hostname}:${port} 访问管理界面。请确认该端口没有被防火墙拦截。`,
      confirmLabel: '修改端口',
    })
    if (ok) save.mutate()
  }

  return (
    <Card className="max-w-xl p-5">
      {confirmNode}
      <h2 className="font-semibold">访问端口</h2>
      <p className="mt-1 text-sm text-muted">
        {q.data && !q.data.supported
          ? '当前运行方式(只监听本机,或在反向代理之后)的端口由启动参数决定,不能在网页修改。'
          : '管理界面的 HTTPS 端口,保存后立即生效。'}
      </p>
      {current !== undefined && (
        <form onSubmit={(e) => void submit(e)} className="mt-4 grid gap-4" noValidate>
          <Field
            label="HTTPS 端口"
            hint="Docker 部署仅在 host 网络下修改直接有效,其他网络模式还需要同步修改端口映射。"
            error={validPort(port) ? undefined : '请填写 1-65535'}
          >
            <Input inputMode="numeric" value={port} onChange={(e) => setPort(e.target.value.trim())} />
          </Field>
          <div>
            <Button type="submit" variant="primary" loading={save.isPending} disabled={!changed}>
              保存端口
            </Button>
          </div>
        </form>
      )}
    </Card>
  )
}
