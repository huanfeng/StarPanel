import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus } from 'lucide-react'
import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { toast } from 'sonner'
import { Button, Card, Switch, TopBar, useConfirm } from '@star/ui'
import { DetailList, EmptyState, FeatureOff, StatusBadge } from '../../components/common'
import { Tabs } from '../../components/Tabs'
import { api } from '../../lib/api'
import { RUN_STATES, configPath, loadSource, type EasytierConfig, type EasytierData } from '../../lib/easytier'
import { formatClock } from '../../lib/format'
import { ConfigEditor, type EditorSeed } from './ConfigEditor'
import { DeviceDialog } from './DeviceDialog'
import { ExportDialog, LogsDialog, SourceDialog, StatusDialog } from './dialogs'
import { ProgramCard } from './ProgramCard'

type Tab = 'configs' | 'program'
type Panel = 'devices' | 'status' | 'source' | 'export' | 'logs'

export default function EasytierPage() {
  const qc = useQueryClient()
  const [params, setParams] = useSearchParams()
  const tab: Tab = params.get('tab') === 'program' ? 'program' : 'configs'
  const setTab = (v: Tab) => setParams(v === 'configs' ? {} : { tab: v }, { replace: true })
  const q = useQuery({
    queryKey: ['easytier'],
    queryFn: () => api<EasytierData>('/api/easytier'),
    refetchInterval: (s) => (s.state.data?.program?.installing ? 1000 : 3000),
  })
  const [busy, setBusy] = useState<string | null>(null)
  const [editor, setEditor] = useState<{ key: number; open: boolean; seed: EditorSeed }>({ key: 0, open: false, seed: {} })
  const [panel, setPanel] = useState<{ kind: Panel; config: EasytierConfig } | null>(null)
  const { confirm: ask, confirmNode } = useConfirm()
  const configs = q.data?.configs ?? []
  const program = q.data?.program
  const refresh = () => qc.invalidateQueries({ queryKey: ['easytier'] })
  const openEditor = (seed: EditorSeed) => setEditor((e) => ({ key: e.key + 1, open: true, seed }))

  async function run(config: EasytierConfig, action: () => Promise<unknown>) {
    setBusy(config.id)
    try {
      await action()
      await refresh()
    } catch (e) {
      toast.error((e as Error).message)
    } finally {
      setBusy(null)
    }
  }
  const toggle = (c: EasytierConfig) =>
    run(c, async () => {
      if (c.enabled && c.run.state === 'running') {
        const ok = await ask({ title: '停止组网', body: `将停止「${c.name}」,通过它访问的其他网络会立即断开。`, confirmLabel: '停止', danger: true })
        if (!ok) return
      }
      await api(configPath(c.id), { method: 'PATCH', body: { enabled: !c.enabled } })
      toast.success(c.enabled ? '已停止' : '已启动')
    })
  const edit = (c: EasytierConfig, copy = false) =>
    run(c, async () => {
      const source = await loadSource(c.id, true)
      openEditor(copy ? { source: { ...source, name: `${source.name} 副本`.slice(0, 40), history: [] } } : { id: c.id, enabled: c.enabled, source })
    })
  const remove = (c: EasytierConfig) =>
    run(c, async () => {
      const ok = await ask({
        title: '删除配置',
        body: `将删除「${c.name}」及其历史版本,此操作无法撤销。${c.enabled ? '正在运行的组网会立即断开。' : ''}`,
        confirmLabel: '删除配置',
        danger: true,
      })
      if (!ok) return
      await api(configPath(c.id), { method: 'DELETE' })
      toast.success('已删除配置')
    })

  return (
    <div className="mx-auto grid w-full max-w-6xl gap-4 p-4 sm:p-6">
      <TopBar title="EasyTier 组网" desc="把多个地点的设备连成一个虚拟网络。可以在这里运行,也可以只管理配置,导出后在其他主机上运行。" />
      {q.data?.disabled ? (
        <FeatureOff name="easytier" label="EasyTier 组网" />
      ) : !q.data ? (
        <Card>
          <EmptyState
            title={q.isError ? '暂时无法读取配置' : '正在加载配置'}
            desc={q.isError ? '管理服务连接中断,页面会自动重试。' : undefined}
            action={q.isError ? <Button onClick={() => void q.refetch()}>立即重试</Button> : undefined}
          />
        </Card>
      ) : (
        <>
          <Tabs
            id="easytier"
            value={tab}
            onChange={setTab}
            items={[
              { value: 'configs', label: '组网配置' },
              { value: 'program', label: '程序' },
            ]}
          />
          {/* 两个面板都保留挂载:切换标签不丢失下载设置里尚未保存的内容 */}
          <div role="tabpanel" id="easytier-program" aria-labelledby="easytier-tab-program" hidden={tab !== 'program'}>
            {program && <ProgramCard program={program} onChanged={refresh} />}
          </div>
          <div role="tabpanel" id="easytier-configs" aria-labelledby="easytier-tab-configs" hidden={tab !== 'configs'}>
            <div className="grid gap-4">
              {program && !program.installed && !program.unsupported && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl bg-warning-soft px-4 py-2.5 text-sm text-warning">
                  <span>{program.installing ? '正在安装 EasyTier 程序。' : '还没有安装 EasyTier 程序,现在只能管理和导出配置。'}</span>
                  <Button size="sm" onClick={() => setTab('program')}>
                    {program.installing ? '查看进度' : '前往安装'}
                  </Button>
                </div>
              )}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-sm text-muted">共 {configs.length} 份配置</p>
                <Button variant="primary" onClick={() => openEditor({})}>
                  <Plus className="size-4" />
                  新建或导入
                </Button>
              </div>
              {configs.length === 0 ? (
                <Card>
                  <EmptyState title="还没有组网配置" desc="可以创建新网络、加入已有网络,或导入现有的 EasyTier 配置。" />
                </Card>
              ) : (
                <div className="grid gap-3 lg:grid-cols-2">
                  {configs.map((c) => (
                    <ConfigCard
                      key={c.id}
                      config={c}
                      busy={busy === c.id}
                      onToggle={() => void toggle(c)}
                      onEdit={() => void edit(c)}
                      onCopy={() => void edit(c, true)}
                      onDelete={() => void remove(c)}
                      onPanel={(kind) => setPanel({ kind, config: c })}
                    />
                  ))}
                </div>
              )}
            </div>
          </div>
        </>
      )}
      {editor.key > 0 && (
        <ConfigEditor
          key={editor.key}
          open={editor.open}
          onOpenChange={(open) => setEditor((e) => ({ ...e, open }))}
          seed={editor.seed}
          tunError={program?.tun_error}
          installed={!!program?.installed}
          onSaved={() => void refresh()}
        />
      )}
      {panel?.kind === 'devices' && <DeviceDialog config={panel.config} onClose={() => setPanel(null)} />}
      {panel?.kind === 'status' && <StatusDialog config={panel.config} onClose={() => setPanel(null)} />}
      {panel?.kind === 'source' && <SourceDialog config={panel.config} onClose={() => setPanel(null)} />}
      {panel?.kind === 'export' && <ExportDialog config={panel.config} onClose={() => setPanel(null)} />}
      {panel?.kind === 'logs' && <LogsDialog config={panel.config} onClose={() => setPanel(null)} />}
      {confirmNode}
    </div>
  )
}

function ConfigCard({
  config: c,
  busy,
  onToggle,
  onEdit,
  onCopy,
  onDelete,
  onPanel,
}: {
  config: EasytierConfig
  busy: boolean
  onToggle: () => void
  onEdit: () => void
  onCopy: () => void
  onDelete: () => void
  onPanel: (kind: Panel) => void
}) {
  const s = c.summary
  const [label, tone] = RUN_STATES[c.run.state] ?? [c.run.state, 'neutral' as const]
  return (
    <Card className="grid min-w-0 content-start gap-3 p-4">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 className="truncate font-semibold">{c.name}</h3>
          <p className="truncate text-xs text-muted">网络 {s.network_name}</p>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <StatusBadge label={label} tone={tone} />
          <Switch checked={c.enabled} disabled={busy} onCheckedChange={onToggle} aria-label={`运行「${c.name}」`} />
        </div>
      </div>
      <DetailList
        items={[
          ['虚拟 IP', s.dhcp ? '自动分配' : s.ipv4 || '未设置'],
          ['对等节点', (s.peers ?? []).join('、') || '无,等待其他节点连接'],
          ['共享网段', (s.proxy_networks ?? []).join('、')],
          ['虚拟网卡', s.no_tun ? '不使用' : '使用'],
          ['修改时间', formatClock(c.updated_at)],
          ['重启次数', c.run.restarts ? String(c.run.restarts) : ''],
          ['错误', c.run.error],
        ]}
      />
      {c.warnings.length > 0 && (
        <details className="rounded-lg bg-warning-soft px-3 py-2 text-xs text-warning">
          <summary className="cursor-pointer font-medium">{c.warnings.length} 条配置提示</summary>
          <ul className="mt-1.5 grid list-disc gap-1 pl-4">
            {c.warnings.map((w) => (
              <li key={w} className="break-words">
                {w}
              </li>
            ))}
          </ul>
        </details>
      )}
      <div className="flex flex-wrap gap-2 border-t border-border pt-3">
        {c.run.state === 'running' && (
          <Button size="sm" variant="soft" onClick={() => onPanel('status')}>
            节点状态
          </Button>
        )}
        <Button size="sm" variant="soft" onClick={() => onPanel('devices')} aria-label={`为「${c.name}」添加设备`}>
          添加设备
        </Button>
        <Button size="sm" onClick={onEdit} disabled={busy} aria-label={`编辑「${c.name}」`}>
          编辑
        </Button>
        <Button size="sm" onClick={() => onPanel('source')} aria-label={`查看「${c.name}」的配置`}>
          查看
        </Button>
        <Button size="sm" onClick={() => onPanel('export')} aria-label={`导出「${c.name}」`}>
          导出
        </Button>
        <Button size="sm" onClick={onCopy} disabled={busy} aria-label={`复制「${c.name}」`}>
          复制
        </Button>
        {c.enabled && (
          <Button size="sm" variant="ghost" onClick={() => onPanel('logs')} aria-label={`查看「${c.name}」的日志`}>
            日志
          </Button>
        )}
        <Button size="sm" variant="ghost" className="ml-auto text-danger" onClick={onDelete} disabled={busy} aria-label={`删除「${c.name}」`}>
          删除
        </Button>
      </div>
    </Card>
  )
}
