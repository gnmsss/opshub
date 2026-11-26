import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react'

export interface BackgroundTaskRecord {
  id: string
  title: string
  status: 'running' | 'success' | 'failed'
  startedAt: number
  finishedAt?: number
  detail?: string
}

interface TaskStreamContextValue {
  tasks: BackgroundTaskRecord[]
  runningCount: number
  drawerOpen: boolean
  setDrawerOpen: (open: boolean) => void
  recordTask: (task: Omit<BackgroundTaskRecord, 'id' | 'startedAt'> & { id?: string }) => string
  updateTask: (id: string, patch: Partial<BackgroundTaskRecord>) => void
  clearFinished: () => void
}

const TaskStreamContext = createContext<TaskStreamContextValue | null>(null)

let taskSeq = 0

export function TaskStreamProvider({ children }: { children: ReactNode }) {
  const [tasks, setTasks] = useState<BackgroundTaskRecord[]>([])
  const [drawerOpen, setDrawerOpen] = useState(false)

  const recordTask = useCallback(
    (task: Omit<BackgroundTaskRecord, 'id' | 'startedAt'> & { id?: string }) => {
      const id = task.id ?? `task-${++taskSeq}-${Date.now()}`
      setTasks((prev) => [{ ...task, id, startedAt: Date.now() }, ...prev].slice(0, 30))
      return id
    },
    [],
  )

  const updateTask = useCallback((id: string, patch: Partial<BackgroundTaskRecord>) => {
    setTasks((prev) => prev.map((t) => (t.id === id ? { ...t, ...patch } : t)))
  }, [])

  const clearFinished = useCallback(() => {
    setTasks((prev) => prev.filter((t) => t.status === 'running'))
  }, [])

  const runningCount = useMemo(() => tasks.filter((t) => t.status === 'running').length, [tasks])

  const value = useMemo(
    () => ({
      tasks,
      runningCount,
      drawerOpen,
      setDrawerOpen,
      recordTask,
      updateTask,
      clearFinished,
    }),
    [tasks, runningCount, drawerOpen, recordTask, updateTask, clearFinished],
  )

  return <TaskStreamContext.Provider value={value}>{children}</TaskStreamContext.Provider>
}

export function useTaskStream() {
  const ctx = useContext(TaskStreamContext)
  if (!ctx) throw new Error('useTaskStream must be used within TaskStreamProvider')
  return ctx
}

export function useOptionalTaskStream() {
  return useContext(TaskStreamContext)
}
