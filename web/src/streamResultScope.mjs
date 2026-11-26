// Never expose a previous task's output during the render that swaps jobs,
// even before React runs the old effect's cleanup and mounts the new one.
export function visibleStreamResult(view, job) {
  return job != null && view?.job === job ? view : null
}

// Scope updates to a unique effect activation, not a server ID or job
// title. React may apply a queued updater after a replacement is mounted.
export function updateStreamResult(view, activation, change) {
  if (view?.activation !== activation) return view
  return { ...view, ...change(view) }
}

// A frame outside the displayed task's target list makes its result
// unconfirmed, rather than showing unlinked content or declaring success.
export function updateStreamTarget(runs, id, change) {
  if (!Object.hasOwn(runs, id)) return { fatal: '结果包含未绑定的服务器记录，不能确认任务结果。' }
  return { runs: { ...runs, [id]: change(runs[id]) } }
}

// A Compose browser stream can end before its persisted outcome reaches the
// client. No terminal frame means unknown even if the browser saw clean EOF.
export function finishComposeStream(runs) {
  return {
    finished: true,
    runs: Object.fromEntries(Object.entries(runs).map(([id, run]) =>
      [id, run.state === 'running' ? { ...run, state: 'unknown' } : run])),
  }
}
