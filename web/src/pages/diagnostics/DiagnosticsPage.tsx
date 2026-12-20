import { useSearchParams } from 'react-router-dom'
import { TopBar } from '@star/ui'
import { Tabs } from '../../components/Tabs'
import { ConnectTab } from './ConnectTab'
import { DnsTab } from './DnsTab'
import { PublicTab } from './PublicTab'

type Tab = 'public' | 'connect' | 'dns'
const TABS: { value: Tab; label: string }[] = [
  { value: 'public', label: '公网与 NAT' },
  { value: 'connect', label: '连通性' },
  { value: 'dns', label: 'DNS 与证书' },
]

export default function DiagnosticsPage() {
  const [params, setParams] = useSearchParams()
  const tab: Tab = TABS.some((t) => t.value === params.get('tab')) ? (params.get('tab') as Tab) : 'public'
  return (
    <div className="mx-auto grid w-full max-w-6xl gap-4 p-4 sm:p-6">
      <TopBar title="网络诊断" desc="检查公网地址与 NAT 类型、目标连通性、域名解析和 HTTPS 证书。" />
      <Tabs id="diag" items={TABS} value={tab} onChange={(v) => setParams(v === 'public' ? {} : { tab: v }, { replace: true })} />
      <div role="tabpanel" id={`diag-${tab}`} aria-labelledby={`diag-tab-${tab}`}>
        {tab === 'public' ? <PublicTab /> : tab === 'connect' ? <ConnectTab /> : <DnsTab />}
      </div>
    </div>
  )
}
