// Measures one frontend served by ../serve:  node bench.mjs NAME URL [SCREENSHOT DIRECTORY]
import { gzipSync } from 'node:zlib'
import { chromium } from 'playwright-core'

const [name, url, shots] = process.argv.slice(2)
const wait = ms => new Promise(r => setTimeout(r, ms)), median = v => v.toSorted((a, b) => a - b)[v.length >> 1]
const browser = await chromium.launch({ channel: 'chromium', headless: true, args: ['--headless=new'], ...process.env.CHROMIUM && { executablePath: process.env.CHROMIUM } })
const cdp = await browser.newBrowserCDPSession()
const out = { name }

// Of 3 loads, each in a profile of its own: when the map is first drawn, and what was fetched for it.
const loads = []
let context, page
for (let i = 0; i < 3; i++) {
  await context?.close()
  context = await browser.newContext({ viewport: { width: 1366, height: 768 }, deviceScaleFactor: 2 })
  page = await context.newPage()
  const errors = []
  page.on('pageerror', e => errors.push(e.message))
  const sizes = [], hosts = new Set()
  page.on('request', r => { if (/^http/.test(r.url())) hosts.add(new URL(r.url()).host) })
  page.on('response', async r => {
    if (r.url().includes('/api/')) return
    const b = await r.body().catch(() => null)
    if (b) sizes.push([b.length, gzipSync(b).length])
  })
  await page.goto(url)
  await page.waitForFunction("performance.getEntriesByName('map').length || (typeof strips !== 'undefined' && strips.size)", null, { polling: 5, timeout: 30000 })
  loads.push(await page.evaluate(() => performance.getEntriesByName('map')[0]?.startTime ?? performance.now()))
  await wait(700)
  Object.assign(out, { raw: sizes.reduce((n, s) => n + s[0], 0), gzip: sizes.reduce((n, s) => n + s[1], 0), hosts: [...hosts], errors })
}
out.mapMs = Math.round(median(loads))
out.isolated = await page.evaluate(() => crossOriginIsolated)
out.gpu = await page.evaluate(() => { const g = document.createElement('canvas').getContext('webgl'); return g?.getParameter(g.getExtension('WEBGL_debug_renderer_info').UNMASKED_RENDERER_WEBGL) })

// CPU of the browser's processes, and the frames, over work.
const cpu = async () => (await cdp.send('SystemInfo.getProcessInfo')).processInfo.reduce((n, p) => n + (p.type === 'renderer' || p.type === 'GPU' ? p.cpuTime : 0), 0)
async function over(work) {
  await page.evaluate(() => { globalThis.gaps = []; let last = performance.now(); globalThis.going = true; const f = t => { gaps.push(t - last); last = t; if (going) requestAnimationFrame(f) }; requestAnimationFrame(f) })
  const c = await cpu(), t = performance.now()
  await work()
  const used = await cpu() - c, s = (performance.now() - t) / 1000
  const gaps = await page.evaluate(() => { going = false; return gaps.slice(2) })
  gaps.sort((a, b) => a - b)
  return { cpuPercent: Math.round(100 * used / s), fps: Math.round(gaps.length / s), p95ms: +gaps[Math.floor(gaps.length * .95)].toFixed(1) }
}
if (shots) await page.screenshot({ path: `${shots}/${name}.png` })
const box = await page.evaluate(() => { const c = document.querySelector('canvas:not([aria-hidden=x])'); const r = c?.getBoundingClientRect(); return r && r.height < 400 ? [r.x, r.y, r.width] : null })
const [x, y, w] = box ?? [146, 257, 1073] // Flutter's canvas is all of the page: its map is where the others' is, about
out.watching = await over(() => wait(4000))
await page.mouse.move(x + w * .4, y + 8)
out.zooming = await over(async () => { for (let i = 0; i < 240; i++) { await page.mouse.wheel(0, i % 80 < 40 ? -40 : 40); await wait(16) } })
await page.keyboard.press('Escape')
await page.mouse.move(x + w * .41, y + 32); await wait(1100)
if (shots) await page.screenshot({ path: `${shots}/${name}-tip.png` })

const target = (await cdp.send('SystemInfo.getProcessInfo')).processInfo.filter(p => p.type === 'renderer').map(p => p.id)
const { execFileSync } = await import('node:child_process')
out.rendererMB = Math.round(Math.max(...target.map(id => +execFileSync('ps', ['-o', 'rss=', '-p', id]))) / 1024)
out.findsText = await page.evaluate(() => find('Files not stored yet'))
out.domText = await page.evaluate(() => document.body.innerText.includes('Files not stored yet'))
const ax = await (await context.newCDPSession(page)).send('Accessibility.getFullAXTree')
out.axNodes = ax.nodes.filter(n => !n.ignored && n.name?.value).length
console.log(JSON.stringify(out))
await browser.close()
