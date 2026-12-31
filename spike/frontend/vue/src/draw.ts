import { ACTIVE, type Block, DONE, firstAfter, type Hit, type Strip, WAITING } from './strips'

export const stripHigh = 18, levelHigh = 24
export interface Colors { card: string; text: string; states: string[] }

export function draw(g: CanvasRenderingContext2D, W: number, dpr: number, blocks: Block[], [a, b]: [number, number], hit: Hit | null, color: Colors) {
  g.clearRect(0, 0, W, g.canvas.height)
  g.font = 11 * dpr + 'px system-ui, sans-serif'
  g.textBaseline = 'middle'
  const px = (x: number) => (x - a) / (b - a) * W, past: number[] = [], high = stripHigh * dpr
  for (const k of blocks) {
    const lo = px(k.lo), hi = px(k.hi)
    if (hi <= 0 || lo >= W) continue
    const X0 = Math.max(0, Math.floor(lo)), X1 = Math.max(X0 + 1, Math.min(W, Math.round(hi))), y = k.level * levelHigh * dpr
    if (X1 - X0 === 1 && past[k.level] === X0) continue // one of many in a pixel
    past[k.level] = X1 - 1
    if (k.level) {
      g.globalAlpha = .35; g.fillStyle = color.states[k.strip.state]!
      g.fillRect(X0, y - (levelHigh - stripHigh) * dpr, X1 - X0, (levelHigh - stripHigh) * dpr)
      g.globalAlpha = 1
    }
    const each = (k.strip.total || 1) / (hi - lo)
    cells(g, k.strip, color.states, X0, X1, y, high, Math.max(0, (X0 - lo) * each), each)
    if (X1 - X0 > 48 * dpr) {
      const name = fitted(g, k.strip.op + ' ' + k.strip.name, X1 - X0 - 12 * dpr), mid = y + high / 2
      g.globalAlpha = .8; g.fillStyle = color.card; g.fillRect(X0 + 2 * dpr, mid - 7 * dpr, g.measureText(name).width + 6 * dpr, 14 * dpr)
      g.globalAlpha = 1; g.fillStyle = color.text; g.fillText(name, X0 + 5 * dpr, mid + dpr / 2)
    }
    if (hit?.block.strip === k.strip) { g.strokeStyle = color.text; g.lineWidth = dpr; g.strokeRect(X0 + dpr / 2, y + dpr / 2, Math.max(0, X1 - X0 - dpr), high - dpr) }
  }
}

// cells gives each column of pixels a band for each state, as high as its share of the bytes there.
function cells(g: CanvasRenderingContext2D, s: Strip, color: string[], X0: number, X1: number, top: number, high: number, first: number, each: number) {
  g.fillStyle = color[WAITING]!; g.fillRect(X0, top, X1 - X0, high)
  let i = firstAfter(s.ends, first)
  const share = [0, 0, 0, 0, 0]
  for (let x = X0; x < X1; x++) {
    const from = first + (x - X0) * each, to = from + each
    share.fill(0)
    while (i < s.ends.length && s.ends[i]! <= from) i++
    for (let j = i; j < s.ends.length; j++) {
      const start = j ? s.ends[j - 1]! : 0
      if (start >= to) break
      const n = Math.min(to, s.ends[j]!) - Math.max(from, start), state = s.states[j]!
      const past = state === ACTIVE ? Math.max(0, Math.min(n, s.front - Math.max(from, start))) : 0
      share[state]! += n - past; share[DONE]! += past
      i = j
    }
    let y = high
    for (let k = share.length - 1; k > WAITING; k--) if (share[k]! > 0) {
      const h = Math.min(y, Math.max(1, Math.round(high * share[k]! / each)))
      g.fillStyle = color[k]!; g.fillRect(x, top + y - h, 1, h); y -= h
    }
  }
}

function fitted(g: CanvasRenderingContext2D, name: string, room: number) {
  if (g.measureText(name).width <= room) return name
  const chars = [...name]
  while (chars.length > 1 && g.measureText(chars.join('') + '…').width > room) chars.pop()
  return chars.join('') + '…'
}
