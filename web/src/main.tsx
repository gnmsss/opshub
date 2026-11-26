import { lazy, StrictMode, Suspense } from 'react'
import { createRoot } from 'react-dom/client'
import { createBrowserRouter, Navigate, RouterProvider } from 'react-router'
import { Spin } from 'antd'
import 'dayjs/locale/zh-cn'
import dayjs from 'dayjs'
import relativeTime from 'dayjs/plugin/relativeTime'

import DynamicExtraRoute from './components/common/DynamicExtraRoute'
import AppShell from './layouts/AppShell'
import DashboardPage from './pages/Dashboard'
import LoginPage from './pages/Login'
import ServersPage from './pages/Servers'
import { OpsHubThemeProvider } from './theme/ThemeProvider'

// Heavy or secondary views: load on demand.
const ServerDetailPage = lazy(() => import('./pages/ServerDetail'))
const DockerPage = lazy(() => import('./pages/Docker'))
const AppsPage = lazy(() => import('./pages/Apps'))
const SitesPage = lazy(() => import('./pages/Sites'))
const RuntimesPage = lazy(() => import('./pages/Runtimes'))
const DatabasesPage = lazy(() => import('./pages/Databases'))
const CronPage = lazy(() => import('./pages/Cron'))
const BackupsPage = lazy(() => import('./pages/Backups'))
const SecurityPage = lazy(() => import('./pages/Security'))
const AlertsPage = lazy(() => import('./pages/Alerts'))
const GovernancePage = lazy(() => import('./pages/Governance'))
const AuditPage = lazy(() => import('./pages/Audit'))
const SettingsPage = lazy(() => import('./pages/Settings'))
const SetupPage = lazy(() => import('./pages/Setup'))

dayjs.extend(relativeTime)
dayjs.locale('zh-cn')

const withSuspense = (node: React.ReactNode) => <Suspense fallback={<Spin />}>{node}</Suspense>

const router = createBrowserRouter([
  { path: '/setup', element: withSuspense(<SetupPage />) },
  { path: '/login', element: <LoginPage /> },
  {
    path: '/',
    element: <AppShell />,
    children: [
      { index: true, element: <DashboardPage /> },
      { path: 'servers', element: <ServersPage /> },
      { path: 'servers/:id', element: withSuspense(<ServerDetailPage />) },
      { path: 'sites', element: withSuspense(<SitesPage />) },
      { path: 'runtimes', element: withSuspense(<RuntimesPage />) },
      { path: 'databases', element: withSuspense(<DatabasesPage />) },
      { path: 'docker', element: withSuspense(<DockerPage />) },
      { path: 'apps', element: withSuspense(<AppsPage />) },
      { path: 'cron', element: withSuspense(<CronPage />) },
      { path: 'backups', element: withSuspense(<BackupsPage />) },
      { path: 'security', element: withSuspense(<SecurityPage />) },
      { path: 'alerts', element: withSuspense(<AlertsPage />) },
      { path: 'notifications', element: <Navigate to="/alerts?tab=channels" replace /> },
      { path: 'governance', element: withSuspense(<GovernancePage />) },
      { path: 'audit', element: withSuspense(<AuditPage />) },
      { path: 'settings', element: withSuspense(<SettingsPage />) },
      // Dynamically resolve capabilities.ui.extra_nav_items before falling back to `/`.
      { path: '*', element: <DynamicExtraRoute /> },
    ],
  },
])

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <OpsHubThemeProvider>
      <RouterProvider router={router} />
    </OpsHubThemeProvider>
  </StrictMode>,
)
