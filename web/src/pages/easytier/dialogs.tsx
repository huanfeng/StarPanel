import { useQuery } from '@tanstack/react-query'
import { Copy, Download } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { Button, Dialog, Field, Select, copyText } from '@star/ui'
import { Check, DetailList, EmptyState, LogView, StatusBadge, type LogEvent } from '../../components/common'
import { api } from '../../lib/api'
import { configPath, loadSource, peerRoute, peersWithNetworks, type EasytierConfig, type NetworkStatus } from '../../lib/easytier'

interface Props {
  config: EasytierConfig
  onClose: () => void
}

const codeClass = 'max-h-[50vh] overflow-auto rounded-lg bg-surface-2 p-3 font-mono text-[12px] leading-relaxed whitespace-pre-wrap break-all'

export function SourceDialog({ config, onClose }: Props) {
  const [secrets, setSecrets] = useState(false)
  // 含密钥的内容不留在缓存里
  const q = useQuery({ queryKey: ['easytier-source', config.id, config.rev, secrets], queryFn: () => loadSource(config.id, secrets), gcTime: 0 })
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="查看配置" description={config.name} className="max-w-2xl">
      <div className="grid gap-3">
        <Check checked={secrets} onChange={setSecrets}>
          显示密钥
        </Check>
        <pre className={codeClass}>{q.error ? q.error.message : (q.data?.toml ?? '正在读取…')}</pre>
      </div>
    </Dialog>
  )
}

export function ExportDialog({ config, onClose }: Props) {
  const [format, setFormat] = useState('toml')
  const [secrets, setSecrets] = useState(false)
  const q = useQuery({
    queryKey: ['easytier-export', config.id, config.rev, format, secrets],
    queryFn: () => api<{ filename: string; content: string }>(`${configPath(config.id)}/export?format=${format}${secrets ? '&secrets=1' : ''}`),
    gcTime: 0,
  })
  const data = q.data
  function save() {
    if (!data) return
    const url = URL.createObjectURL(new Blob([data.content], { type: 'text/plain;charset=utf-8' }))
    const a = document.createElement('a')
    a.href = url
    a.download = data.filename
    a.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  return (
    <Dialog
      open
      onOpenChange={(o) => !o && onClose()}
      title="导出配置"
      description={config.name}
      className="max-w-2xl"
      footer={
        <>
          <Button
            disabled={!data}
            onClick={async () => {
              if (data && (await copyText(data.content))) toast.success('已复制配置')
              else toast.error('无法写入剪贴板,可选中后手动复制')
            }}
          >
            <Copy className="size-4" />
            复制
          </Button>
          <Button variant="primary" disabled={!data} onClick={save}>
            <Download className="size-4" />
            下载文件
          </Button>
        </>
      }
    >
      <div className="grid gap-3">
        <Field
          label="格式"
          hint={
            format === 'compose'
              ? '配置已内嵌,在 Linux 主机上执行 docker compose up -d 即可运行,需要 Docker Compose 2.23.1 或更新版本。'
              : '供 easytier-core -c 使用。自行运行时请加上 --rpc-portal 127.0.0.1:15888,否则管理端口会监听所有网卡。'
          }
        >
          <Select
            value={format}
            onValueChange={setFormat}
            options={[
              { value: 'toml', label: 'EasyTier 配置(TOML)' },
              { value: 'compose', label: 'Docker Compose' },
            ]}
          />
        </Field>
        <Check checked={secrets} onChange={setSecrets}>
          包含密钥
        </Check>
        <p className="text-xs text-muted">
          {secrets ? '导出内容含网络密钥,拿到它的人可以加入网络,请妥善保管。' : '密钥已替换为占位文本,使用前需要填回真实密钥。'}
        </p>
        <pre className={codeClass}>{q.error ? q.error.message : (data?.content ?? '正在生成…')}</pre>
      </div>
    </Dialog>
  )
}

export function StatusDialog({ config, onClose }: Props) {
  const q = useQuery({
    queryKey: ['easytier-status', config.id],
    queryFn: () => api<NetworkStatus>(`${configPath(config.id)}/status`),
    refetchInterval: 3000,
  })
  const peers = q.data ? peersWithNetworks(q.data) : []
  const failed = (q.data?.connectors ?? []).filter((c) => c.status !== 0)
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="节点状态" description={config.name} className="max-w-3xl">
      <div className="grid gap-3">
        {q.error && (
          <p className="text-sm text-danger" role="alert">
            {q.error.message}
          </p>
        )}
        {failed.length > 0 && (
          <p className="break-all rounded-lg bg-warning-soft px-3 py-2 text-sm text-warning">尚未连上:{failed.map((c) => c.url.url).join('、')}</p>
        )}
        {q.isLoading ? (
          <EmptyState title="正在读取状态" />
        ) : (
          <div className="grid gap-3 sm:grid-cols-2">
            {peers.map((p) => {
              const local = p.cost === 'Local'
              return (
                <div key={p.id} className="grid min-w-0 content-start gap-2 rounded-lg border border-border p-3">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="truncate font-medium">{p.hostname || '未命名节点'}</h3>
                    <StatusBadge label={peerRoute(p.cost)} tone={local ? 'neutral' : p.cost === 'p2p' ? 'success' : 'warning'} />
                  </div>
                  <DetailList
                    items={[
                      ['虚拟 IP', p.ipv4 || '未分配'],
                      ['共享网段', p.networks],
                      ['延迟', local ? '' : `${p.lat_ms} ms`],
                      ['丢包', local ? '' : p.loss_rate],
                      ['接收/发送', local ? '' : `${p.rx_bytes} / ${p.tx_bytes}`],
                      ['协议', local ? '' : p.tunnel_proto],
                      ['NAT 类型', p.nat_type],
                      ['版本', p.version],
                    ]}
                  />
                </div>
              )
            })}
          </div>
        )}
      </div>
    </Dialog>
  )
}

export function LogsDialog({ config, onClose }: Props) {
  const logs = useQuery({
    queryKey: ['easytier-logs', config.id],
    queryFn: () => api<{ events: LogEvent[] | null }>(`${configPath(config.id)}/logs`),
    refetchInterval: 3000,
  })
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="运行日志" description={config.name} className="max-w-2xl">
      <LogView
        events={logs.data ? (logs.data.events ?? []) : undefined}
        kinds={{ process: '进程', easytier: 'EasyTier' }}
        loading={logs.isLoading}
        error={logs.error?.message}
        onReload={() => void logs.refetch()}
        reloading={logs.isFetching}
      />
    </Dialog>
  )
}
