import { QueryClient, QueryClientProvider, useMutation, useQuery } from '@tanstack/react-query'
import { MotionConfig } from 'motion/react'
import { useEffect } from 'react'
import { BrowserRouter, Navigate, Route, Routes, useNavigate } from 'react-router-dom'
import { Toaster, toast } from 'sonner'
import { Activity, Cpu, Gauge, Globe, Network, Route as RouteIcon, Server, Settings, ShieldCheck, Waypoints } from 'lucide-react'
import { AppShell, Logo, SidebarAccount, TooltipProvider, type NavGroup } from '@star/ui'
import { VersionBadge } from './components/VersionBadge'
import { BRAND_GLYPH } from './lib/brand'
import { api, ApiError, logout, setUnauthorizedHandler, type SessionInfo } from './lib/api'
import Login from './pages/Login'
import Overview from './pages/Overview'
import SettingsPage from './pages/Settings'
import RulesPage from './pages/rules/RulesPage'
import DdnsPage from './pages/ddns/DdnsPage'
import ProxyPage from './pages/ProxyPage'
import CertsPage from './pages/CertsPage'
import EasytierPage from './pages/easytier/EasytierPage'
import DiagnosticsPage from './pages/diagnostics/DiagnosticsPage'
import SystemPage from './pages/SystemPage'

const queryClient = new QueryClient({
  defaultOptions: {
    queries: { retry: (n, e) => !(e instanceof ApiError && e.status < 500) && n < 2, refetchOnWindowFocus: true, staleTime: 3000 },
  },
})

export const NAV: NavGroup[] = [
  { items: [{ to: '/', label: '概览', icon: Gauge, end: true }] },
  {
    title: '网络',
    items: [
      { to: '/traversal', label: 'STUN 穿透', icon: Network },
      { to: '/forward', label: '端口转发', icon: RouteIcon },
      { to: '/ddns', label: '动态域名', icon: Globe },
      { to: '/easytier', label: 'EasyTier 组网', icon: Waypoints },
    ],
  },
  {
    title: 'Web 服务',
    items: [
      { to: '/proxy', label: '反向代理', icon: Server },
      { to: '/certs', label: '证书', icon: ShieldCheck },
    ],
  },
  {
    title: '系统',
    items: [
      { to: '/system', label: '运行状态', icon: Cpu },
      { to: '/diagnostics', label: '网络诊断', icon: Activity },
      { to: '/settings', label: '设置', icon: Settings },
    ],
  },
]

function Account({ username }: { username: string }) {
  const out = useMutation({
    mutationFn: logout,
    onSuccess: () => {
      queryClient.clear()
      window.location.replace(`${import.meta.env.BASE_URL}login`)
    },
    onError: (e: Error) => toast.error(e.message),
  })
  return <SidebarAccount username={username} onLogout={() => out.mutate()} pending={out.isPending} />
}

function Shell() {
  const session = useQuery({ queryKey: ['session'], queryFn: () => api<SessionInfo>('/api/session'), staleTime: Infinity })
  if (session.error instanceof ApiError && session.error.status === 401) return <Navigate to="/login" replace />
  return (
    <AppShell
      brand={
        <div className="flex items-center gap-2">
          <Logo name="StarPanel" glyph={BRAND_GLYPH} />
          {session.data?.version && <VersionBadge version={session.data.version} />}
        </div>
      }
      nav={NAV}
      sidebarFooter={session.data ? <Account username={session.data.username} /> : null}
    />
  )
}

function Routing() {
  const navigate = useNavigate()
  useEffect(() => {
    setUnauthorizedHandler(() => {
      queryClient.clear()
      navigate('/login', { replace: true })
    })
  }, [navigate])
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route element={<Shell />}>
        <Route index element={<Overview />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="/traversal" element={<RulesPage key="stun" mode="stun" />} />
        <Route path="/forward" element={<RulesPage key="forward" mode="forward" />} />
        <Route path="/ddns" element={<DdnsPage />} />
        <Route path="/easytier" element={<EasytierPage />} />
        <Route path="/proxy" element={<ProxyPage />} />
        <Route path="/certs" element={<CertsPage />} />
        <Route path="/diagnostics" element={<DiagnosticsPage />} />
        <Route path="/system" element={<SystemPage />} />
        {/* 旧版界面的地址 */}
        <Route path="/rules" element={<Navigate to="/traversal" replace />} />
        <Route path="/stun" element={<Navigate to="/traversal?tab=settings" replace />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  )
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <MotionConfig reducedMotion="user">
        <TooltipProvider>
          <BrowserRouter basename={import.meta.env.BASE_URL.replace(/\/$/, '')}>
            <Routing />
          </BrowserRouter>
          <Toaster richColors position="top-center" />
        </TooltipProvider>
      </MotionConfig>
    </QueryClientProvider>
  )
}
