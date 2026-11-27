import { useLayoutEffect, useMemo } from 'react'
import { createRequestScope } from '../hostScope.mjs'

export function useRequestScope(key: unknown) {
  const scope = useMemo(() => createRequestScope(), [key])
  useLayoutEffect(() => { scope.open(); return () => scope.close() }, [scope])
  return scope
}
