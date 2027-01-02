# WebAssembly

Does this module run as wasm, and what is missing where it does?

**Yes, as a library over `memstore`, with no change to it.** The core, `memstore`, and every
analyzer and op that builds without cgo compile for `js/wasm` and `wasip1/wasm`, and rebuild
byte-exact under node and in Firefox. **No, as the CLI**: `fsstore` needs `modernc.org/sqlite`,
whose libc has no wasm port, and `cli`, `browse` and `tree` import it.

| | builds | blocked by |
|---|---|---|
| core, `memstore`; tar, cpio, zip, gzip, zlibstream, deflate, ext4, partclone, bootimg, zimage, aes, zipcrypto; `zlib@1`, `zipvfs`, `sqliteblob` | yes | |
| `preflate@1`, `hdiffpatch@1`, so `builtin` | no | cgo, which Go lacks on wasm |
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
- **HDiffPatch (threads off), libzstd's one file**: each C and C++ file compiles with `zig cc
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

## Rebuilding in the browser, to download

`unpack/`: the server sends a plan (`Archive.ParcelPlan`: the recipes, and which blobs they need), then those
blobs the browser lacks, byte for byte as stored, still compressed (`Archive.ParcelBlobs`, up to 4,096 a request). The
browser keeps each response and builds the file, checked against its hash. The browse page, so also both of
`mount`'s, has a **Rebuild here** button when `REASSEMBLE_UNPACK_DIR` names what `unpack/build.sh` made.

**It works** for `splice`, `blockmap`, `hdiffpatch`, `preflate` and `zlib`, which these files use. The other ops but
the keyed ones are compiled in and untried, among them all that call zlib's `DeflateEach`. Two releases each of three files, ingested and
packed; all six rebuilt byte-exact under node, and the second release's in Firefox (2026-12-29,
M4 Max, loopback, one run each, with zlib still a C module, about twice as fast as the Go one is there):

| | file | parcel | bundle | server CPU, `get` | server CPU, parcel | Firefox, build |
|---|---|---|---|---|---|---|
| tar.gz, level 6 | 66.7 MB | 64.5 MB | 53.9 MB | 6.3 s | 0.31 s | 11.2 s |
| zip | 22.8 MB | 13.4 MB | 9.6 MB | 2.4 s | 0.09 s | 3.7 s |
| ext4 | 167.8 MB | 37.5 MB | 29.1 MB | 0.6 s | 0.21 s | 1.7 s |

A parcel is plan and blobs in one, all a first download fetches. Later ones, one after another in Firefox, over
http by a name that is not localhost:

| | fetched | of which plan | blobs kept from before |
|---|---|---|---|
| first tar.gz | 67.4 MB | | 0 of 12,394 |
| second release's | 2.2 MB | 1.3 MB | 12,266 of 12,368 |
| first zip | 13.3 MB | | 0 of 2,009 |
| second release's | 0.5 MB | 0.26 MB | 1,984 of 2,037 |
| first ext4, of the tar.gz's files | 1.2 MB | | 11,806 of 11,808 |
| one already fetched | 0.8 MB | all | all |

**From a file the person has** (`basis.go`; **Rebuild from my copy…**): the browser reads it where it is, and
looks in zips, tars and gzips, six deep, for what the plan names, compressed streams included. It hashes only
what is of a size the plan has, runs no analysis, and does not fetch or build what only makes something found. With
nothing kept from before (Firefox, loopback, one run each, the second release from the first):

| | fetched, no file | with it | reading it | build |
|---|---|---|---|---|
| zip from the older zip | 13.4 MB | 0.59 MB | 0.5 s | 0.8 s, from 4.7 s |
| tar.gz from the older tar.gz | 65.8 MB | 28.8 MB | 7.2 s | 9.9 s |
| ext4 from the older tar.gz of its files | 38.8 MB | 2.3 MB | 6.2 s | 0.8 s |

The first column is measured for the zip, and the parcel and its plan added up for the others. The tar.gz's 28.8 MB
are 133 changed files, 91.6 MB unpacked and mostly large binaries, sent whole: the store has the older as deltas of
the newer, not the other way. Deltas made for the receiver, as `Export`'s `reverse` does, would cut them, at the server's cost.
A file is not kept, and is picked again each time. ext4 and other images are not looked in.

CPU is of a whole process, opening the store included. What is left of the parcel's is choosing recipes, a
query an object: 0.07-0.25 s, the same for every download of an object until its recipes change, so
it could be kept.

- `hdiffpatch@1` is patched in Go (`hdiff.go`), tested against the C differ. preflate-rs, unchanged,
  is a module beside Go's; recreation alone does not need the line analysis does.
- A delta brings its whole base, so a parcel can be larger than its file. The page does not compare them yet.
- What only a recipe with a key builds is refused (409): the parcel would hold the key. Download it as before.
- The mounted folder cannot use this: the kernel wants bytes, which something on that machine must build.

- Kept in IndexedDB, as OPFS and the Cache API want https; to 4 GB, the longest unused deleted first. Without
  it nothing is kept. If a build from kept blobs fails they are dropped and fetched again, and if a blob is gone since the plan,
  planned again: both tried, as was a kept response cut short. Eviction and a full quota are untried.
- Compressing small blobs together as they are sent would save 7-18% of a first download for 0.05-0.28 s of CPU,
  but by request, not by blob. A trained zstd dictionary saved less. LZ4 made them larger.

**Missing, in order:**

1. Preflate on several workers: most of the tar.gz's time, on one core of the browser's.
2. Memory: temporaries are on Go's heap, 0.4-0.6 GB here, and wasm32 ends at 4 GiB. They could be OPFS files. A
   file of many GB is untried.
3. Plans kept by the server, 0.1 s each for the tar.gz, and smaller: they are most of what a later download fetches.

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
