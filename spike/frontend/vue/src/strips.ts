// What /api/mount/chunks tells, and how it is laid out: nothing here is drawn, or Vue's.
export const [WAITING, QUEUED, ACTIVE, DONE, REUSED] = [0, 1, 2, 3, 4]
export const stateNames = ['waiting', 'read, to be unpacked', 'under way', 'done', 'stored already']

export interface Strip {
  id: number; row: number; op: string; name: string; unit?: string; total: number; state: number; per: number
  under: number; at: number; len: number; front: number; ends: number[]; states: number[]
}
interface Changed extends Omit<Strip, 'front' | 'ends' | 'states'> { reset?: boolean; from: number; lens: number[]; runs: [number, number, number][] }
export interface ChunksEvent { gone?: number[] | null; tasks?: Changed[] | null; fronts?: [number, number][] }
export interface Block { strip: Strip; up: Block | null; level: number; lo: number; hi: number }
export interface Hit { block: Block; cell: number }

export function apply(strips: Map<number, Strip>, ev: ChunksEvent) {
  for (const id of ev.gone ?? []) strips.delete(id)
  for (const { reset, from, lens, runs, ...t } of ev.tasks ?? []) {
    const old = strips.get(t.id)
    const s: Strip = Object.assign(old ?? { front: 0, ends: [], states: [] }, { ...t, under: t.under ?? 0, at: t.at ?? 0, len: t.len ?? 0 })
    if (reset) { s.ends = []; s.states = [] }
    s.ends.length = from
    let at = from ? s.ends[from - 1]! : 0
    for (const n of lens) s.ends.push(at += n)
    while (s.states.length < s.ends.length) s.states.push(WAITING)
    for (const [i, n, state] of runs) s.states.fill(state, i, i + n)
    strips.set(t.id, s)
  }
  for (const [id, front] of ev.fronts ?? []) { const s = strips.get(id); if (s) s.front = front }
}

// firstAfter is the first cell that ends after byte at.
export function firstAfter(ends: number[], at: number) {
  let lo = 0, hi = ends.length
  while (lo < hi) { const m = (lo + hi) >> 1; if (ends[m]! > at) hi = m; else lo = m + 1 }
  return lo
}

// blocksOf lays out row's strips: each under the place it is of in the one above, as wide as that.
export function blocksOf(strips: Map<number, Strip>, row: number): Block[] {
  const under = new Map<number, Strip[]>(), out: Block[] = []
  for (const s of strips.values()) if (s.under) { const k = under.get(s.under); if (k) k.push(s); else under.set(s.under, [s]) }
  const lay = (strip: Strip, up: Block | null, level: number, lo: number, hi: number) => {
    const b = { strip, up, level, lo, hi }, across = (v: number) => lo + (hi - lo) * Math.min(1, v / (strip.total || 1))
    out.push(b)
    for (const k of under.get(strip.id) ?? []) lay(k, b, level + 1, k.len ? across(k.at) : lo, k.len ? across(k.at + k.len) : hi)
  }
  const top = strips.get(row)
  if (top) lay(top, null, 0, 0, 1)
  return out
}

// hitAt is the block at level and x, how far across the job, or one beside it within near.
export function hitAt(blocks: Block[], level: number, x: number, near: number): Hit | null {
  const off = (b: Block) => Math.max(b.lo - x, x - b.hi, 0)
  let block: Block | null = null
  for (const b of blocks) if (b.level === level && off(b) <= near && (!block || off(b) < off(block))) block = b
  if (!block) return null
  const { ends, total } = block.strip, i = firstAfter(ends, (x - block.lo) / (block.hi - block.lo) * total)
  return { block, cell: Math.max(0, Math.min(i, ends.length - 1)) }
}
