<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, shallowRef } from 'vue'
import { bytes } from './api'
import { draw, levelHigh, stripHigh, type Colors } from './draw'
import { apply, blocksOf, hitAt, stateNames, type Block, type ChunksEvent, type Hit, type Strip } from './strips'

const props = defineProps<{ row: number }>()
const strips = new Map<number, Strip>() // changed in place many times a second: not reactive
let blocks: Block[] = [], source: EventSource, drawing = 0, resting = 0
const canvas = ref<HTMLCanvasElement>(), tip = ref<HTMLElement>()
const view = shallowRef<[number, number]>([0, 1]), hit = shallowRef<Hit | null>(null), tipFor = shallowRef<Hit | null>(null)
const pointer = ref({ x: 0, y: 0, left: 0, top: 0 }), levels = ref(3), beat = ref(0)
const zoomed = computed(() => view.value[1] - view.value[0] < 1)

const tipRows = computed(() => {
  void beat.value
  if (!tipFor.value) return []
  const { block: { strip: s, up }, cell } = tipFor.value, from = cell ? s.ends[cell - 1]! : 0
  return [['Size', bytes(s.total)], ['State', stateNames[s.state]],
    ['Chunk', `${(cell + 1).toLocaleString()} of ${s.ends.length.toLocaleString()}, ${stateNames[s.states[cell]!]}`],
    ['Where', `${bytes(s.ends[cell]! - from)} at ${bytes(from)}`], ...up ? [['Part of', up.strip.op + ' ' + up.strip.name]] : []]
})
const tipAt = computed(() => {
  void tipRows.value
  const w = tip.value?.offsetWidth ?? 300, h = tip.value?.offsetHeight ?? 130, { left, top } = pointer.value
  return { left: Math.max(8, Math.min(left + 14, innerWidth - w - 8)) + 'px', top: (top + 22 + h <= innerHeight ? top + 14 : top - 14 - h) + 'px' }
})

const drawSoon = () => { drawing ||= requestAnimationFrame(paint) }
function paint() {
  drawing = 0
  const c = canvas.value
  if (!c?.clientWidth) return
  const dpr = devicePixelRatio, W = Math.round(c.clientWidth * dpr), H = Math.round((levels.value * levelHigh - 6) * dpr)
  if (c.width !== W) c.width = W
  if (c.height !== H) c.height = H
  draw(c.getContext('2d')!, W, dpr, blocks, view.value, hit.value, colors())
  if (blocks.length) performance.mark('map')
}
// colors resolves light-dark(), which a canvas cannot.
function colors(): Colors {
  const probe = document.body.appendChild(document.createElement('i'))
  const [card, text, ...states] = ['card', 'dim', 'line', 'queued', 'active', 'done', 'reused'].map(v => { probe.style.color = `var(--${v})`; return getComputedStyle(probe).color })
  probe.remove()
  return { card: card!, text: text!, states }
}

const at = (e: MouseEvent) => { const [a, b] = view.value; return a + (b - a) * e.offsetX / canvas.value!.clientWidth }
function look(a: number, b: number) {
  const w = Math.min(1, Math.max(b - a, 1e-8))
  a = Math.max(0, Math.min(a, 1 - w))
  view.value = [a, a + w]
  drawSoon()
}
function hideTip() { clearTimeout(resting); tipFor.value = null }
function move(e: PointerEvent) {
  if (dragged(e)) return
  pointer.value = { x: at(e), y: e.offsetY, left: e.clientX, top: e.clientY }
  const old = hit.value
  hit.value = hitUnder()
  if (hit.value?.block.strip !== old?.block.strip || hit.value?.cell !== old?.cell || !tipFor.value) {
    hideTip()
    if (hit.value) resting = window.setTimeout(() => { tipFor.value = hit.value }, 600)
  }
  drawSoon()
}
function hitUnder() {
  const { x, y } = pointer.value, [a, b] = view.value, level = Math.floor(y / levelHigh)
  return y - level * levelHigh > stripHigh ? null : hitAt(blocks, level, x, 3 * (b - a) / canvas.value!.clientWidth)
}
function leave() { hit.value = null; hideTip(); drawSoon() }
function wheel(e: WheelEvent) {
  hideTip()
  const x = at(e), [a, b] = view.value, k = Math.exp(Math.max(-50, Math.min(50, e.deltaY)) / 100)
  look(x - (x - a) * k, x + (b - x) * k)
}
let drag: { x: number; a: number; b: number; moved: boolean } | null = null
function down(e: PointerEvent) {
  hideTip()
  canvas.value!.setPointerCapture(e.pointerId)
  drag = { x: e.clientX, a: view.value[0], b: view.value[1], moved: false }
}
function dragged(e: PointerEvent) {
  if (!drag || !e.buttons) return false
  const by = (drag.x - e.clientX) / canvas.value!.clientWidth * (drag.b - drag.a)
  drag.moved ||= Math.abs(drag.x - e.clientX) > 4
  if (drag.moved) look(drag.a + by, drag.b + by)
  return true
}
function click() {
  if (drag?.moved || !hit.value) return
  let b: Block | null = hit.value.block
  while (b && b.lo === view.value[0] && b.hi === view.value[1]) b = b.up
  look(b?.lo ?? 0, b?.hi ?? 1)
}
const key = (e: KeyboardEvent) => { if (e.key === 'Escape') look(0, 1) }

onMounted(() => {
  source = new EventSource('/api/mount/chunks')
  source.onopen = () => strips.clear() // each connection is sent them all
  source.onmessage = e => {
    apply(strips, JSON.parse(e.data) as ChunksEvent)
    blocks = blocksOf(strips, props.row)
    levels.value = blocks.reduce((n, b) => Math.max(n, b.level + 1), levels.value)
    beat.value++
    drawSoon()
  }
  addEventListener('resize', drawSoon)
  addEventListener('keydown', key)
})
onBeforeUnmount(() => { source.close(); hideTip(); removeEventListener('resize', drawSoon); removeEventListener('keydown', key) })
</script>

<template>
  <div class="map" :class="{ zoomed }">
    <canvas ref="canvas" :style="{ height: levels * levelHigh - 6 + 'px' }" @pointermove="move" @pointerleave="leave" @pointerdown="down" @click="click" @wheel.prevent="wheel" />
    <button v-if="zoomed" @click="look(0, 1)">Zoomed in: see all</button>
    <Teleport to="body">
      <div v-if="tipFor" ref="tip" class="tip" role="tooltip" :style="tipAt">
        <b>{{ tipFor.block.strip.op }} {{ tipFor.block.strip.name }}</b>
        <dl><template v-for="[k, v] in tipRows" :key="k"><dt>{{ k }}</dt><dd>{{ v }}</dd></template></dl>
      </div>
    </Teleport>
  </div>
</template>
