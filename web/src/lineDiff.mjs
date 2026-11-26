/**
 * Standard Myers O(ND) shortest-edit-script line-level diff algorithm.
 * Pure ESM so it can be shared directly between the React FileEditor and Node unit tests.
 */

function splitLines(text) {
  if (text === '') return []
  return text.split('\n')
}

/**
 * Compute a minimal line-level diff between `before` and `after`.
 * @param {string} before
 * @param {string} after
 * @returns {Array<{ kind: 'same' | 'del' | 'add', line: string, oldLine: number | null, newLine: number | null }>}
 */
export function computeLineDiff(before, after) {
  if (before === after) {
    const lines = splitLines(before)
    return lines.map((line, i) => ({ kind: 'same', line, oldLine: i + 1, newLine: i + 1 }))
  }

  const a = splitLines(before)
  const b = splitLines(after)
  const n = a.length
  const m = b.length

  // Trim shared prefix and suffix to shrink the Myers search space dramatically.
  let prefix = 0
  while (prefix < n && prefix < m && a[prefix] === b[prefix]) prefix++

  let suffix = 0
  while (suffix < n - prefix && suffix < m - prefix && a[n - 1 - suffix] === b[m - 1 - suffix]) suffix++

  const midA = a.slice(prefix, n - suffix)
  const midB = b.slice(prefix, m - suffix)
  const midOps = myersDiff(midA, midB)

  const out = []
  for (let i = 0; i < prefix; i++) {
    out.push({ kind: 'same', line: a[i], oldLine: i + 1, newLine: i + 1 })
  }

  let oldNo = prefix + 1
  let newNo = prefix + 1
  for (const op of midOps) {
    if (op.kind === 'same') {
      out.push({ kind: 'same', line: op.line, oldLine: oldNo++, newLine: newNo++ })
    } else if (op.kind === 'del') {
      out.push({ kind: 'del', line: op.line, oldLine: oldNo++, newLine: null })
    } else {
      out.push({ kind: 'add', line: op.line, oldLine: null, newLine: newNo++ })
    }
  }

  for (let i = 0; i < suffix; i++) {
    const idxA = n - suffix + i
    const idxB = m - suffix + i
    out.push({ kind: 'same', line: a[idxA], oldLine: idxA + 1, newLine: idxB + 1 })
  }

  return out
}

function myersDiff(a, b) {
  const n = a.length
  const m = b.length
  if (n === 0) return b.map((line) => ({ kind: 'add', line }))
  if (m === 0) return a.map((line) => ({ kind: 'del', line }))

  const max = n + m
  // Cap extreme pathological diffs (e.g. two completely unrelated 10k-line files) to keep UI responsive.
  if (max > 4000) {
    return [
      ...a.map((line) => ({ kind: 'del', line })),
      ...b.map((line) => ({ kind: 'add', line })),
    ]
  }

  const offset = max
  let v = new Int32Array(2 * max + 1)
  const trace = []

  for (let d = 0; d <= max; d++) {
    trace.push(v.slice())
    for (let k = -d; k <= d; k += 2) {
      let x
      if (k === -d || (k !== d && v[offset + k - 1] < v[offset + k + 1])) {
        x = v[offset + k + 1]
      } else {
        x = v[offset + k - 1] + 1
      }
      let y = x - k
      while (x < n && y < m && a[x] === b[y]) {
        x++
        y++
      }
      v[offset + k] = x
      if (x >= n && y >= m) {
        return backtrack(trace, a, b, d, offset)
      }
    }
  }
  return []
}

function backtrack(trace, a, b, finalD, offset) {
  let x = a.length
  let y = b.length
  const ops = []

  for (let d = finalD; d > 0; d--) {
    const v = trace[d]
    const k = x - y
    let prevK
    if (k === -d || (k !== d && v[offset + k - 1] < v[offset + k + 1])) {
      prevK = k + 1
    } else {
      prevK = k - 1
    }
    const prevX = v[offset + prevK]
    const prevY = prevX - prevK

    while (x > prevX && y > prevY) {
      ops.push({ kind: 'same', line: a[x - 1] })
      x--
      y--
    }
    if (x === prevX) {
      ops.push({ kind: 'add', line: b[y - 1] })
      y--
    } else {
      ops.push({ kind: 'del', line: a[x - 1] })
      x--
    }
  }

  while (x > 0 && y > 0) {
    ops.push({ kind: 'same', line: a[x - 1] })
    x--
    y--
  }

  ops.reverse()
  return ops
}

/**
 * Summarize added/removed/unchanged line counts from a diff result.
 * @param {Array<{ kind: 'same' | 'del' | 'add' }>} rows
 */
export function summarizeLineDiff(rows) {
  let added = 0
  let removed = 0
  let unchanged = 0
  for (const row of rows) {
    if (row.kind === 'add') added++
    else if (row.kind === 'del') removed++
    else unchanged++
  }
  return { added, removed, unchanged }
}
