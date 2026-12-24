import { useMemo, useState } from 'react'

type Op = { kind: 'eq' | 'del' | 'add'; a?: number; b?: number }
/** One row of the side-by-side view: a line on the left, the right or both. */
type Row = { left?: number; right?: number; kind: 'eq' | 'change' }
type Piece = { rows: Row[] } | { hidden: Row[]; id: number }

const CONTEXT = 3

/** Line diff by longest common subsequence: policies are a few hundred lines. */
function diffLines(a: string[], b: string[]): Op[] {
  // Trim the common head and tail so the table only covers the changed middle.
  let start = 0
  while (start < a.length && start < b.length && a[start] === b[start]) start++
  let endA = a.length
  let endB = b.length
  while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) endA--, endB--
  const n = endA - start
  const m = endB - start
  const w = m + 1
  const lcs = new Uint32Array((n + 1) * w)
  for (let i = n - 1; i >= 0; i--)
    for (let j = m - 1; j >= 0; j--)
      lcs[i * w + j] = a[start + i] === b[start + j] ? lcs[(i + 1) * w + j + 1] + 1 : Math.max(lcs[(i + 1) * w + j], lcs[i * w + j + 1])

  const ops: Op[] = []
  for (let k = 0; k < start; k++) ops.push({ kind: 'eq', a: k, b: k })
  let i = 0
  let j = 0
  while (i < n || j < m) {
    if (i < n && j < m && a[start + i] === b[start + j]) ops.push({ kind: 'eq', a: start + i++, b: start + j++ })
    else if (j < m && (i === n || lcs[i * w + j + 1] >= lcs[(i + 1) * w + j])) ops.push({ kind: 'add', b: start + j++ })
    else ops.push({ kind: 'del', a: start + i++ })
  }
  for (let k = 0; k < a.length - endA; k++) ops.push({ kind: 'eq', a: endA + k, b: endB + k })
  return ops
}

/** Pairs each run of removed lines with the added lines after it, row by row. */
function toRows(ops: Op[]): Row[] {
  const rows: Row[] = []
  let k = 0
  while (k < ops.length) {
    if (ops[k].kind === 'eq') {
      rows.push({ left: ops[k].a, right: ops[k].b, kind: 'eq' })
      k++
      continue
    }
    const dels: number[] = []
    const adds: number[] = []
    while (k < ops.length && ops[k].kind !== 'eq') {
      if (ops[k].kind === 'del') dels.push(ops[k].a!)
      else adds.push(ops[k].b!)
      k++
    }
    for (let r = 0; r < Math.max(dels.length, adds.length); r++) rows.push({ left: dels[r], right: adds[r], kind: 'change' })
  }
  return rows
}

/** Folds unchanged runs longer than the context around each change. */
function fold(rows: Row[]): Piece[] {
  const near = rows.map(() => false)
  rows.forEach((r, i) => {
    if (r.kind !== 'change') return
    for (let d = -CONTEXT; d <= CONTEXT; d++) if (rows[i + d]) near[i + d] = true
  })
  const pieces: Piece[] = []
  let i = 0
  while (i < rows.length) {
    const show = near[i]
    const run: Row[] = []
    while (i < rows.length && near[i] === show) run.push(rows[i++])
    pieces.push(show ? { rows: run } : { hidden: run, id: i })
  }
  return pieces
}

export function PolicyDiff(props: { before: string; after: string; beforeLabel: string; afterLabel: string }) {
  const a = useMemo(() => props.before.split('\n'), [props.before])
  const b = useMemo(() => props.after.split('\n'), [props.after])
  const rows = useMemo(() => toRows(diffLines(a, b)), [a, b])
  const pieces = useMemo(() => fold(rows), [rows])
  const [open, setOpen] = useState<Set<number>>(new Set())
  const removed = rows.filter((r) => r.kind === 'change' && r.left !== undefined).length
  const added = rows.filter((r) => r.kind === 'change' && r.right !== undefined).length

  const line = (r: Row, key: number) => (
    <div key={key} className={`pdiff-row ${r.kind}`}>
      <span className="pdiff-num">{r.left !== undefined ? r.left + 1 : ''}</span>
      <span className={`pdiff-code${r.kind === 'change' ? (r.left !== undefined ? ' del' : ' blank') : ''}`}>
        {r.left !== undefined ? a[r.left] || ' ' : ''}
      </span>
      <span className="pdiff-num">{r.right !== undefined ? r.right + 1 : ''}</span>
      <span className={`pdiff-code${r.kind === 'change' ? (r.right !== undefined ? ' add' : ' blank') : ''}`}>
        {r.right !== undefined ? b[r.right] || ' ' : ''}
      </span>
    </div>
  )

  return (
    <div className="pdiff">
      <div className="pdiff-head">
        <span>{props.beforeLabel}</span>
        <span>
          {props.afterLabel}
          {(added > 0 || removed > 0) && (
            <span className="pdiff-stat">
              <span className="pdiff-plus">+{added}</span> <span className="pdiff-minus">−{removed}</span>
            </span>
          )}
        </span>
      </div>
      <div className="pdiff-body">
        {added === 0 && removed === 0 ? (
          <div className="pdiff-none">No changes.</div>
        ) : (
          pieces.map((p, pi) =>
            'rows' in p ? (
              p.rows.map((r, ri) => line(r, pi * 100000 + ri))
            ) : open.has(p.id) ? (
              p.hidden.map((r, ri) => line(r, pi * 100000 + ri))
            ) : (
              <button key={`f${p.id}`} className="pdiff-fold" onClick={() => setOpen((s) => new Set(s).add(p.id))}>
                Show {p.hidden.length} unchanged {p.hidden.length === 1 ? 'line' : 'lines'}
              </button>
            ),
          )
        )}
      </div>
    </div>
  )
}
