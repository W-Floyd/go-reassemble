# WebAssembly

Does this module run as wasm, and what is missing where it does?

**Yes, as a library over `memstore`, with no change to it.** The core, `memstore`, and every
analyzer and op that builds without cgo compile for `js/wasm` and `wasip1/wasm`, and rebuild
byte-exact under node and in Firefox. **No, as the CLI**: `fsstore` needs `modernc.org/sqlite`,
whose libc has no wasm port, and `cli`, `browse` and `tree` import it.

| | builds | blocked by |
|---|---|---|
| core, `memstore`; tar, cpio, zip, gzip, zlibstream, deflate, ext4, partclone, bootimg, zimage, aes, zipcrypto | yes | |
| `preflate@1`, `zlib@1`, `hdiffpatch@1`, `zipvfs`, `sqliteblob`, so `builtin` | no | cgo, which Go lacks on wasm |
| `fsstore`, `tree`, `browse`, `cli` | no | SQLite first; anything behind it is untested |

The tests of `analyze/{ext4,gzip,zlibstream,zipcrypto}`, `ops/{blockmap,partclone,aesctr}` and
`internal/{anchors,chunktree,chunkwin,minhash}` pass on `js/wasm`. The root's, `analyze/deflate`'s and
`analyze/bootimg`'s do not build there: they import `fsstore` or `builtin`.

## Speed

Go source trees, tarred and gzipped (`main.go`, 2026-12-22, M-series Mac, one run each). Seconds,
ingest / rebuild:

| | native, 16 procs | native, 1 proc | node, js | node, wasip1 |
|---|---|---|---|---|
| 28.9 MB tar | 0.26 / 0.02 | 0.28 / 0.03 | 1.35 / 0.13 | 1.45 / 0.13 |
| 7.2 MB tar.gz, level 6 | 0.39 / 0.13 | 1.47 / 0.57 | 3.50 / 1.45 | 3.78 / 1.59 |
| 2.9 MB tar.gz, level 9 | 0.30 / 0.08 | 0.96 / 0.37 | 2.19 / 0.87 | 2.28 / 0.90 |

2.3-5x slower than native on one core; Go on wasm has only one. Firefox took 6.0 / 2.1 s for the level 6
archive. The blobs and recipe counts match native's. The module is 11.6 MB, 3.1 MB gzipped. Memory
peaked near 370 MiB for 53 MB of input: `memstore` and its temporaries are on the heap, and wasm32
stops at 4 GiB.

Without preflate, streams under `deflate.SetRankflateFrom` stay whole. At 1 (every stream offered) an
0.8 MB zip of 158 members took 1.17 s to ingest, against 0.10 s native on 16 procs.

## The native parts

- **preflate-rs** builds for `wasm32-unknown-unknown` (0.7 MB, no imports) but traps on most real
  streams: `run_depth_candidates` spawns threads whatever `parallel` says. Taking its existing
  serial branch when `cfg!(target_family = "wasm")`, one line in the fork, fixes it: corrections are
  then byte-identical to native's and streams rebuild. Two streams, 7.2 and 2.9 MB: analyze 1.05 and
  0.59 s (native, all cores: 0.19 and 0.08), recreate 0.66 and 0.42 s (0.13 and 0.07).
- A Rust panic traps on wasm: `catch_unwind` cannot turn it into an error, so the host must
  drop the instance and store the stream whole. 120 damaged streams caused none.
- **zlib, HDiffPatch (threads off), libzstd's one file**: each C and C++ file compiles with `zig cc
  -target wasm32-wasi`. Not linked or run; libsais and OpenMP not tried.

They would be modules of their own beside Go's, called through `syscall/js` (`go:wasmimport` on
wasip1), with frames copied between the two memories.

## Decomposing in the browser, to upload

A sender's browser decomposes a file, asks the receiver which objects it holds, and sends a bundle of the
rest; the receiver imports it, which proves each recipe by building it, the file by its BLAKE3. `upload/`
is that loop, over `Export` and `Import` as they are: `Have` is the held objects.

**It works.** Two consecutive releases of a source tree, the receiver holding the first (2026-12-26,
M4 Max, node; the receiver native, one run each):

| | file | sent | decompose, wasm | receiver proves it |
|---|---|---|---|---|
| tar | 142.3 MB | 1.75 MB | 6.4 s | 0.6 s |
| tar.gz, level 6 | 33.1 MB | 1.76 MB | 21.4 s | 1.2 s |
| the same, AES-CBC, sender has the key | 33.1 MB | 1.76 MB | 22.6 s | 1.4 s |
| the same, no key | 33.1 MB | 33.1 MB | 0.1 s | |

These ran three or four at a time. Memory reached 1.0-1.6 GB.

**BLAKE3 is not the limit** (`blake3/`, the Rust crate with `wasm32_simd`, 51 KB). A file splits into
16 MiB subtrees, each hashed by any worker from its own `File.slice`, joined by chaining value; no
`SharedArrayBuffer`, so no cross-origin isolation. The hash equals native's.

| MB/s | 1 worker | 4 | 8 |
|---|---|---|---|
| zeebo/blake3 in Go's wasm | 733 | | |
| Rust, node, shared memory | 2073 | 7989 | 15716 |
| Rust, Firefox, `File.slice` | 1030 | 2355 | 2594 |

Others, MB/s: AES-CBC in Go's wasm 154, WebCrypto 7344 (CTR 5177), `DecompressionStream` 603 of output (all
node); an OPFS sync access handle in Firefox 680 written, 100k random 4 KiB reads a second (cached).

**Deflate parameters are.** The tar.gz took 15 s longer than its tar, about 9.5 MB/s of plain text on
Go's one core.

**Missing, in order:**

1. A store that spills to OPFS. `memstore` keeps every inflated image on a heap that ends at 4 GiB.
   Firefox gives an origin 10 GB by default.
2. Asking on the way down. `upload/` decomposes everything, then asks. If ingest could ask, by batch, whether
   the receiver holds an object it has just named, it would not open what is held, nor look for the
   parameters of a stream it will not need to rebuild.
3. A transfer in pieces. A bundle is one zstd stream, neither resumable nor sent before decomposing ends.
   Blobs could go one by one as found, each checked against its name on arrival; recipes last.
4. preflate as a module beside Go's (above), and one instance per worker for deflate.
5. The receiver takes recipes from someone it may not trust: it needs limits on output size, depth, memory
   and build time, and pins on what the sender was told is held until the import ends.
6. A choice about keys. `upload/` exports with `Keys`, so the recipes the receiver gets hold the sender's
   AES keys. Without it, what only those recipes build is sent whole, still encrypted. The sender should choose.

## Next, if wanted

1. The preflate-rs line, and a `js` backend for `ops/preflate`: makes stores' `preflate@1` recipes
   buildable in a browser.
2. A read-only store over HTTP ranges, to browse and rebuild from a hosted store. It needs the
   index in some form other than SQLite through modernc.

## Run

From the repository's root, `OUT` a directory outside it:

```
GOOS=js GOARCH=wasm go build -trimpath -ldflags='-s -w' -o $OUT/wasm.wasm ./spike/wasm
$(go env GOROOT)/lib/wasm/go_js_wasm_exec $OUT/wasm.wasm FILE...
cp spike/wasm/index.html $(go env GOROOT)/lib/wasm/wasm_exec.js $OUT && python3 -m http.server -d $OUT
```

The upload loop, `K` a directory of hex keys or left out; and the hash, whose `index.html` wants `big.bin`, a
power of two of 16 MiB pieces, beside it and runs from the console as `await go()`:

```
upload have OLD have.txt K; upload send NEW have.txt out.bundle K; upload recv OLD out.bundle NEW K
RUSTFLAGS='-C target-feature=+simd128' cargo build --release --target wasm32-unknown-unknown
```

`preflate.mjs` takes the FFI crate built as a `cdylib` with the line above changed.
