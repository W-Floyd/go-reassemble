# A web frontend in Vue or in Flutter

The same part of the mount's page made twice: status, the live map (strips from `/api/mount/chunks`,
zoom, drag, a tip on resting) and a list of refs. Left out of both, in the map: what became of a pack's
blobs, a delta's base, steps and joins, and any job's place beside another's.

**Parked: the pages stay as they are, HTML with no build step.** Vue, if either. Flutter costs a store on a LAN little in speed, but its page is a picture: the
browser cannot find text in it, and a file name in a script its font lacks is boxes, or a request to Google.

Chromium 1243, M4 Max, 601 strips of 300,000 chunks, 40 of them changing every 100 ms (`serve`), one
run each. CPU is of the renderer and GPU processes, as a share of a core.

|  | today's page | Vue 3.5, Vite 8 | Flutter 3.44, JS | Flutter, wasm |
|---|---|---|---|---|
| Fetched, gzip | 23 KB | 32 KB | 3.2 MB | 2.6 MB |
| Map drawn after | 92 ms | 66 ms | 321 ms | 224 ms |
| CPU watching / zooming | 11 / 17% | 9 / 13% | 40 / 42% | 15 / 19% |
| Frames a second | 60 | 60 | 60 | 60 |
| Renderer's memory | 259 MB | 213 MB | 534 MB | 361 MB |
| Browser's find sees the text | yes | yes | no | no |
| Clean build | none | 1 s | 14 s | 16 s |

Today's page does more than the others, so its row flatters them a little. Loads are from this machine.

- **Nothing here is faster than what there is.** The map is a canvas in all of them. A framework would buy
  types, parts in files of their own, and tests of the layout; `strips.ts` and `draw.ts` are the page's own
  functions with types, where Flutter needed them written again.
- **A build step is the real cost.** `go:embed` of one HTML file needs none, and `go install` works from
  the repo. Either of these needs its output committed, or made before `go build`.
- Flutter asks fonts.gstatic.com for Roboto, and for each script it lacks, even with
  `--no-web-resources-cdn`. `build.sh` stops both; other scripts then need their fonts served, too.
- Its text is told to assistive technology only once that is asked for, by a button it hides in the page.
- One `drawVertices` of tens of thousands crashed skwasm (memory access out of bounds) and not CanvasKit.
  Calls of 2,400 are fine.
- `vue-tsc` 3.4.5 does not run on TypeScript 7: 6.0.3 is pinned.

## Running

    (cd vue && npm ci && npm run build)
    (cd flutter && ./build.sh --wasm)
    go run ./serve -dir vue/dist                               # made-up data
    go run ./serve -dir vue/dist -api http://HOST:PORT         # a real mount, only read
    (cd bench && npm ci && node bench.mjs vue http://127.0.0.1:8190/)
