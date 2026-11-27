import { useLayoutEffect, useMemo } from 'react'
import { App } from 'antd'

// Ant Design dialogs live outside the page tree. Revoke their callbacks and
// destroy them before another host becomes actionable, releasing closed handles.
export function useScopedModal(key: unknown) {
  const { modal } = App.useApp()
  const lifetime = useMemo(() => ({ active: true, destroy: new Set<() => void>() }), [key])
  useLayoutEffect(() => {
    lifetime.active = true
    return () => {
      lifetime.active = false
      for (const destroy of lifetime.destroy) destroy()
      lifetime.destroy.clear()
    }
  }, [lifetime])
  return useMemo(() => {
    const scoped = (method: typeof modal.confirm): typeof modal.confirm => config => {
      if (!lifetime.active) return {
        destroy() {}, update() {},
        then: resolve => Promise.resolve(false).then(resolve),
      }
      let destroy: (() => void) | undefined
      let closed = false
      const instance = method({
        ...config,
        onOk: (...args) => { if (lifetime.active) return config.onOk?.(...args) },
        onCancel: (...args) => { if (lifetime.active) return config.onCancel?.(...args) },
        afterClose: () => {
          closed = true
          if (destroy) lifetime.destroy.delete(destroy)
          config.afterClose?.()
        },
      })
      destroy = instance.destroy
      if (!closed) lifetime.destroy.add(destroy)
      return instance
    }
    return {
      ...modal,
      confirm: scoped(modal.confirm), info: scoped(modal.info),
      warning: scoped(modal.warning), error: scoped(modal.error), success: scoped(modal.success),
    }
  }, [modal, lifetime])
}
