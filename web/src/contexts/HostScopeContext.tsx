import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useState, type ReactNode } from 'react'

import { useLocation, useNavigate } from 'react-router'
import { hostScopeLocation, serverIdFromPath } from '../hostScope.mjs'
import { useRequestScope } from '../hooks/useRequestScope'

import { api, type Server } from '../api'

export type HostScopeValue = 'all' | string

interface HostScopeContextValue {
  servers: Server[]
  loading: boolean
  scopeServerId: HostScopeValue
  setScopeServerId: (id: HostScopeValue) => void
  selectedServer: Server | null
  refreshServers: () => Promise<void>
}

const HostScopeContext = createContext<HostScopeContextValue | null>(null)

export function HostScopeProvider({ children }: { children: ReactNode }) {
  const [servers, setServers] = useState<Server[]>([])
  const [loading, setLoading] = useState(true)
  const location = useLocation()
  const navigate = useNavigate()
  const routeServerId = serverIdFromPath(location.pathname)
  const [localScope, setScopeServerIdState] = useState<HostScopeValue>('all')
  const scopeServerId = routeServerId ?? localScope
  const reads = useRequestScope('servers')
  useLayoutEffect(() => {
    if (routeServerId) setScopeServerIdState(routeServerId)
  }, [routeServerId])

  const refreshServers = useCallback(async () => {
    const lease = reads.begin()
    if (!lease.current()) return
    try {
      const list = await api.listServers()
      if (!lease.current()) return
      setServers(list)

    } catch {
      /* keep previous list */
    } finally {
      if (lease.current()) setLoading(false)
    }
  }, [reads])

  useEffect(() => {
    void refreshServers()
    const timer = window.setInterval(() => {
      void refreshServers()
    }, 15_000)
    return () => window.clearInterval(timer)
  }, [refreshServers])

  const setScopeServerId = useCallback((id: HostScopeValue) => {
    const next = id || 'all'
    setScopeServerIdState(next)
    const destination = hostScopeLocation(location.pathname, location.search, next)
    if (destination) navigate(destination)
  }, [location.pathname, location.search, navigate])

  const selectedServer = useMemo(
    () => (scopeServerId === 'all' ? null : servers.find((s) => s.id === scopeServerId) ?? null),
    [servers, scopeServerId],
  )

  const value = useMemo(
    () => ({
      servers,
      loading,
      scopeServerId,
      setScopeServerId,
      selectedServer,
      refreshServers,
    }),
    [servers, loading, scopeServerId, setScopeServerId, selectedServer, refreshServers],
  )

  return <HostScopeContext.Provider value={value}>{children}</HostScopeContext.Provider>
}

export function useHostScope() {
  const ctx = useContext(HostScopeContext)
  if (!ctx) throw new Error('useHostScope must be used within HostScopeProvider')
  return ctx
}
