import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { Field, Select } from '@star/ui'
import { api } from '../lib/api'
import { DEFAULT_NETWORK, proxyOptions, type OutboundProxy } from '../lib/outbound'

export const useProxies = () => useQuery({ queryKey: ['proxies'], queryFn: () => api<{ proxies: OutboundProxy[] }>('/api/proxies') })

/** 选择下载所用的代理;代理在「设置 → 下载代理」里维护。 */
export function ProxySelect({ value, onChange, disabled }: { value: string; onChange: (id: string) => void; disabled?: boolean }) {
  const q = useProxies()
  return (
    <Field
      label="下载代理"
      hint={
        <>
          无法直接访问 GitHub 时选择。
          <Link to="/settings?tab=proxies" className="text-accent hover:underline">
            管理代理
          </Link>
        </>
      }
    >
      <Select
        value={value || DEFAULT_NETWORK}
        onValueChange={(v) => onChange(v === DEFAULT_NETWORK ? '' : v)}
        options={proxyOptions(q.data?.proxies, value)}
        disabled={disabled}
      />
    </Field>
  )
}
