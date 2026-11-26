import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'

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
  const [scopeServerId, setScopeServerIdState] = useState<HostScopeValue>('all')

  const refreshServers = useCallback(async () => {
    try {
      const list = await api.listServers()
      setServers(list)
      setScopeServerIdState((prev) => {
        if (prev === 'all') return 'all'
        return list.some((s) => s.id === prev) ? prev : 'all'
      })
    } catch {
      /* keep previous list */
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void refreshServers()
    const timer = window.setInterval(() => {
      void refreshServers()
    }, 15_000)
    return () => window.clearInterval(timer)
  }, [refreshServers])

  const setScopeServerId = useCallback((id: HostScopeValue) => {
    setScopeServerIdState(id || 'all')
  }, [])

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
