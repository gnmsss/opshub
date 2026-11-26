import assert from 'node:assert/strict'
import test from 'node:test'

import { computeLineDiff, summarizeLineDiff } from '../src/lineDiff.mjs'

function reconstruct(rows) {
  const before = rows.filter((r) => r.kind !== 'add').map((r) => r.line).join('\n')
  const after = rows.filter((r) => r.kind !== 'del').map((r) => r.line).join('\n')
  return { before, after }
}

test('computeLineDiff returns only unchanged lines when content is identical', () => {
  const src = 'server {\n  listen 80;\n  server_name example.com;\n}'
  const rows = computeLineDiff(src, src)
  assert.equal(rows.length, 4)
  assert.ok(rows.every((r, i) => r.kind === 'same' && r.oldLine === i + 1 && r.newLine === i + 1))
  assert.deepEqual(summarizeLineDiff(rows), { added: 0, removed: 0, unchanged: 4 })
})

test('computeLineDiff handles single-line insertion at top without shifting subsequent lines into diff noise', () => {
  const before = ['line 1', 'line 2', 'line 3', 'line 4', 'line 5'].join('\n')
  const after = ['# header comment', 'line 1', 'line 2', 'line 3', 'line 4', 'line 5'].join('\n')
  const rows = computeLineDiff(before, after)

  assert.deepEqual(summarizeLineDiff(rows), { added: 1, removed: 0, unchanged: 5 })
  assert.deepEqual(rows[0], { kind: 'add', line: '# header comment', oldLine: null, newLine: 1 })
  assert.deepEqual(rows[1], { kind: 'same', line: 'line 1', oldLine: 1, newLine: 2 })
  assert.deepEqual(rows[5], { kind: 'same', line: 'line 5', oldLine: 5, newLine: 6 })
  assert.deepEqual(reconstruct(rows), { before, after })
})

test('computeLineDiff handles single-line deletion at top without marking tail as modified', () => {
  const before = ['# remove me', 'alpha', 'beta', 'gamma'].join('\n')
  const after = ['alpha', 'beta', 'gamma'].join('\n')
  const rows = computeLineDiff(before, after)

  assert.deepEqual(summarizeLineDiff(rows), { added: 0, removed: 1, unchanged: 3 })
  assert.deepEqual(rows[0], { kind: 'del', line: '# remove me', oldLine: 1, newLine: null })
  assert.deepEqual(rows[1], { kind: 'same', line: 'alpha', oldLine: 2, newLine: 1 })
  assert.deepEqual(reconstruct(rows), { before, after })
})

test('computeLineDiff isolates middle replacement while keeping prefix and suffix unchanged', () => {
  const before = ['a', 'b', 'old-1', 'old-2', 'c', 'd'].join('\n')
  const after = ['a', 'b', 'new-1', 'c', 'd'].join('\n')
  const rows = computeLineDiff(before, after)

  assert.deepEqual(summarizeLineDiff(rows), { added: 1, removed: 2, unchanged: 4 })
  assert.equal(rows[0].kind, 'same')
  assert.equal(rows[1].kind, 'same')
  assert.equal(rows[rows.length - 2].kind, 'same')
  assert.equal(rows[rows.length - 1].kind, 'same')
  assert.deepEqual(reconstruct(rows), { before, after })
})

test('computeLineDiff handles empty files and multi-hunk edits accurately', () => {
  assert.deepEqual(computeLineDiff('', ''), [])

  const fromEmpty = computeLineDiff('', 'first\nsecond')
  assert.deepEqual(summarizeLineDiff(fromEmpty), { added: 2, removed: 0, unchanged: 0 })

  const toEmpty = computeLineDiff('first\nsecond', '')
  assert.deepEqual(summarizeLineDiff(toEmpty), { added: 0, removed: 2, unchanged: 0 })

  const before = ['k1: 1', 'k2: 2', 'k3: 3', 'k4: 4', 'k5: 5', 'k6: 6'].join('\n')
  const after = ['k0: 0', 'k1: 1', 'k2: 20', 'k3: 3', 'k4: 4', 'k6: 6', 'k7: 7'].join('\n')
  const rows = computeLineDiff(before, after)
  assert.deepEqual(reconstruct(rows), { before, after })
  assert.deepEqual(summarizeLineDiff(rows), { added: 3, removed: 2, unchanged: 4 })
})
