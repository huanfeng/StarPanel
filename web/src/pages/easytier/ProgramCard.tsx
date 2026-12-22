import { useMutation } from '@tanstack/react-query'
import { Download, Upload } from 'lucide-react'
import { useRef, useState } from 'react'
import { toast } from 'sonner'
import { Button, Card, Field, Input, formatSize } from '@star/ui'
import { ProxySelect } from '../../components/ProxySelect'
import { uploadFile, api } from '../../lib/api'
import { DetailList, StatusBadge } from '../../components/common'
import type { EasytierProgram } from '../../lib/easytier'

/** 程序安装状态。未安装时仍可管理和导出配置,只是不能在本机运行。 */
export function ProgramCard({ program: p, onChanged }: { program: EasytierProgram; onChanged: () => Promise<unknown> }) {
  const [mirror, setMirror] = useState(p.mirror)
  const [proxy, setProxy] = useState(p.proxy)
  const file = useRef<HTMLInputElement>(null)
  const install = useMutation({
    mutationFn: async () => {
      if (mirror.trim() !== p.mirror || proxy !== p.proxy) await api('/api/easytier/program/settings', { method: 'PUT', body: { mirror, proxy } })
      await api('/api/easytier/program/install', { method: 'POST' })
    },
    onSettled: () => onChanged(),
    onError: (e: Error) => toast.error(e.message),
  })
  const upload = useMutation({
    mutationFn: (f: File) => uploadFile('/api/easytier/program/upload', f),
    onSuccess: () => toast.success('已安装 EasyTier'),
    onSettled: () => onChanged(),
    onError: (e: Error) => toast.error(e.message),
  })
  if (p.unsupported) return <p className="rounded-xl bg-warning-soft px-4 py-2.5 text-sm text-warning">{p.unsupported}。仍可管理和导出配置。</p>
  if (p.installed)
    return (
      <Card className="grid gap-3 p-4">
        <div className="flex items-center justify-between gap-3">
          <h2 className="font-semibold">EasyTier 程序</h2>
          <StatusBadge label="已安装" tone="success" />
        </div>
        <DetailList
          items={[
            ['版本', p.version],
            ['虚拟网卡', p.tun_error ? `不可用:${p.tun_error}` : '可用'],
          ]}
        />
        <p className="text-sm text-muted">版本随 StarPanel 更新。StarPanel 升级后如果需要新版本,会在这里提示重新下载。</p>
      </Card>
    )
  const busy = p.installing || install.isPending || upload.isPending
  const percent = p.total > 0 ? Math.min(100, Math.floor((p.done / p.total) * 100)) : 0
  return (
    <Card className="grid gap-3 p-4">
      <div>
        <h2 className="font-semibold">安装 EasyTier {p.version}</h2>
        <p className="text-sm text-muted">在本机运行组网前需要安装官方程序。只管理和导出配置时不用安装。安装包会核对校验值,与官方发布不一致时拒绝安装。</p>
      </div>
      <ProxySelect value={proxy} onChange={setProxy} disabled={busy} />
      <Field label="下载镜像" hint="可选。没有代理时可以填写镜像前缀,例如 https://mirror.example.com。">
        <Input value={mirror} onChange={(e) => setMirror(e.target.value)} disabled={busy} placeholder="留空则直接从 GitHub 下载" spellCheck={false} />
      </Field>
      {p.installing && (
        <div className="grid gap-1 text-sm text-muted" role="status">
          <div className="h-1.5 overflow-hidden rounded-full bg-surface-2">
            <div className="h-full bg-accent transition-[width]" style={{ width: `${percent}%` }} />
          </div>
          {p.done > 0 ? `已下载 ${formatSize(p.done)}${p.total > 0 ? ` / ${formatSize(p.total)}` : ''}` : '正在准备安装'}
        </div>
      )}
      {p.error && !p.installing && (
        <p className="break-words text-sm text-danger" role="alert">
          {p.error}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <Button variant="primary" onClick={() => install.mutate()} loading={install.isPending || p.installing} disabled={busy}>
          <Download className="size-4" />
          下载并安装
        </Button>
        <Button onClick={() => file.current?.click()} loading={upload.isPending} disabled={busy}>
          <Upload className="size-4" />
          上传安装包
        </Button>
        <input
          ref={file}
          type="file"
          accept=".zip"
          className="hidden"
          aria-label="选择 EasyTier 安装包"
          onChange={(e) => {
            const f = e.target.files?.[0]
            e.target.value = ''
            if (f) upload.mutate(f)
          }}
        />
      </div>
      <p className="break-all text-xs text-muted">上传时请选择官方的 {p.asset}</p>
    </Card>
  )
}
