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

`preflate.mjs` takes the FFI crate built as a `cdylib` with the line above changed.
