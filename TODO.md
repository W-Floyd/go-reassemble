# TODO

## Do now

Ranked by expected time saved on the trial packages (2026-12-17/18): ingest 214 + 172 s,
pack 2,337 s, verify 77 s, aliases 286 s; a third release's ingest 427 s, 402 s
of it one 40.8 GB tar.gz (analysis alone 243 s at 20 groups, with resumed analysis's lead
found by binary search and its last checks behind their workers).

1. preflate skipping stored blocks (fork brief): at least 56% of that 40.8 GB stream is stored
   blocks, emulated byte by byte. When it lands, bump the pin and re-time; a new op version
   if its corrections change.
2. Pack: 26% of each pair's time is outside the diff (store reads, `AloneSize`). Log each
   pair's read, alone-size and diff times, then overlap them with the diff. 207 pairs of
   1-100 MB took 1,477 s (14%) for deltas within 10% of alone: reject such pairs sooner.
3. `--effort expose` for large deflate streams: store the stream whole, record its plain
   text as a view (members found, bytes not kept), and leave preflate to `compact`.
4. Verify: `seekableBlob.decode` (store/fsstore/seekable.go) allocates both buffers per
   frame; the verify spent 6 of its 15 CPU minutes in the kernel, likely faults. Reuse
   them, counted so an evicted frame still being copied is not overwritten.
5. Library observability and steering:
   a. hdiffpatch's diff has only its expected time: an atomic counter in its match loop
      (vendored `_search_cover`, run on several threads, several diffs at once), polled
      from Go, would give it a real one. Ops served at random (sqliteblob's `Random`)
      report nothing.
   b. Short batches: an ingest holds `fsstore.Batch` for a whole file (checkpoints commit
      but keep it), so pack's commits wait behind it; background work cannot interleave.
   c. Priorities: foreground (ingest, verify, get) and background (pack, compact, aliases,
      rescan) in the context; one scheduler of CPU slots and memory, foreground first
      (generalizing the alias pool's idleGate); `Pause`/`Resume(Background)`. Two stops
      for background work, so optional work never holds up a shutdown: graceful, at the
      next safe point (between pairs, blobs, objects), keeping what is done; and hard, at
      once, abandoning work in flight (an ingest's optional alias kinds, a diff mid-way),
      leaving the store as the last commit left it.
   d. `reassemble serve`: one archive taking ingest/pack/compact requests across processes,
      with status and pause/resume.
6. Decide: the tree writes a full copy of every compacted object (each ZIPVFS map
   database, built from its recipe, ~25 GB a release, and a verify's time on every ref
   set). Placeholders by default with an opt-in to build, follow --effort, or a FUSE tree.
7. The aliases step rebuilds a large preflate object to read it: the 40.8 GB tar.gz's took
   667+ s, the step's whole tail. The cache pin (docs/plan.md) would make it a file read.
8. A streaming zipvfs analyzer (page map, then slots in file order) so tar members need no
   scratch copy: ~25 GB of scratch writes and reads a release.
9. Hand sqliteblob zipvfs's plain database in memory rather than spooled (~580 MB a
   UFI_MD, ~4.6 GB at -j 8): ~30 GB of scratch I/O a release, partly absorbed by the page
   cache.

## Ranged builds

Goal: serve bytes [off, off+n) of an object without building everything before it, so that a
library can answer HTTP range requests and resumed downloads. `Archive.OpenRange` and the
`Ranged` interface are built and merged (c678f1e), as are `BuildRange` for `splice@1`,
`blockmap@1` (via `CopySegmentsRange`) and `preflate@2` (its frame index: a range costs the
frames that own it, resumed from 32 KiB of plain text where the stream is
position-determined); every other op falls back to building from its start and discarding
the prefix. What `OpenRange` serves is checked against the object's range table. Do the
remaining steps in order: each is usable alone, and every unconverted op
keeps falling back.

1. zipvfs and sqliteblob.
   - zipvfs: map [off, off+n) of the file to its pieces and page images, and ask the plain
     database (input 0) only for the pages those images hold. Build reads the whole
     residue (small) and derives `Plan(p, residue, size)` from it alone — Header +
     pieces in file order, each piece's output offset the sum of preceding lengths
     (Walk puts the header+map in the first residue piece). Residue pieces
     (`Page==0`) copy from the residue; page pieces ask the plain input via
     `OpenRange((Page-1)*PageSize, PageSize)` per page, merging adjacent pages, and
     recompress each page with the params (check `len(image) == p.Len`). Keep Build's
     plain-size check: `inputs[0].Size() == h.Size`. The plain database is not
     necessarily a stored blob — Build streams a held input and uses `ReaderAt` past
     `MaxHeld` (1 GiB) — so read through the input's range API, not a stored-blob
     assumption. Building the plan reads every piece's header; cache it (step 3).
   - sqliteblob: `Op.ReaderAt` already reconstructs page by page (`makePlan`,
     `cell.first`..`cell.last`, `plan.cuts`); `BuildRange` delegates to it and copies
     [off, off+n) — a page needs every cell overlapping it, so a range pays for its
     edge cells in full. `makePlan` reads the whole skeleton; cache the plan. `Env` is
     `CreateTemp` only, so the cache is package-side keyed by (skeleton hash, params,
     size), or `Env` is extended deliberately.
2. Caches. Neighbouring ranges repeat the same lead-ins, plans and edge cells. Add a
   per-archive LRU, bounded by bytes, of built preflate frames, of sqliteblob and zipvfs
   plans, and of parsed range tables (a 40 GB object's is 5 MB, its root 160k compressions), keyed by node hash plus frame or page, and including the op version in the key
   (a pre-release bump like preflate@2 must not hit a stale cache). Then a resumed
   download costs one frame, not a warm-up every time. The module has no LRU dependency:
   add one deliberately or write the ~40-line LRU. Caching is performance-only:
   correctness must hold with caches off; test both.
3. Tests, as rows of existing tables. In TestIngestRebuild (builtin/ingest_test.go:317)
   and TestAnalyze (analyze/deflate), add the invariant: for random (off, n), including
   0, size−1, the edges of every segment and frame, and n crossing them, `OpenRange` gives
   exactly `Build`'s bytes [off, off+n). Run it with the ops' `BuildRange` used and
   bypassed. The core-API half is covered: `TestOpenRangeRandomInvariant` and
   `TestOpenRangeRangedEqualsFallback` (range_test.go). preflate@2 is covered by
   `TestRebuildFrom` (ops/preflate: every frame edge, resumable or not), five ranges per
   path in TestAnalyze, and `optest.Golden`'s range check of every Ranged fixture; frame
   ownership off by one and a wrong first byte fail them. Left: TestIngestRebuild, random
   (off, n), and the mutation checks:
   - dropped boundary bits;
   - a segment cut one byte short.
   These are caught by the byte comparison against `Build`, and at serve time by
   `OpenRange`'s range table (`TestOpenRangeChecksTheBytes`).
4. preflate@1 streams have no frame index, so their ranges still rebuild from the start.
   preflate@1 stays registered beside @2 (a rebase cannot add an input). A backfill pass
   rebuilds each once, records where each frame's output starts (the recreator would have to
   report it, through ops/preflate/ffi), and stores a preflate@2 recipe beside the @1 one.

## Do later

- A pack with nothing new still took 26 s on the store: 23,176 blobs skipped at ~1 ms
  each (paths, tried keys, signatures looked up one at a time). Batch the lookups.
- Before the first release: reset every op and analyzer version to 1 (bumped meanwhile on
  each behavior change so the trial store keeps working; `deflate` is at 8) with
  `builtin.Rebases`, which renames stores' records on open, and regenerate ops.lock and
  fixtures.
- Writes from another goroutine during `fsstore.Batch` join that batch, and roll back with
  it: what ingest's concurrent children rely on. Concurrent `Ingest` calls on one store
  share it too; give each its own batch.
- On Linux, `syncPaths` still fsyncs each file and directory in turn at the end of a batch.
  Measure on real hardware, and sync them concurrently if it pays.
- A deflate stream with one block of more than `preflate.ChunkPlain` of plain text cannot be
  framed, and is analyzed whole in memory (up to `PlainLimit`). Go's own encoder writes such
  blocks at 256 KiB, not seen at 64 MiB yet.
- `preflate.PlainLimit` (1 GiB of plain text) bounded memory; now that streams are framed it
  only guards against deflate bombs. Raise it (multi-GB deflated images in zips are real).
- Range tables are recorded whenever an archive digests an object, before it is stored: a
  digest whose object is never stored (an ingest failing outside a batch) leaves its row,
  which only `Forget` removes. gc could sweep tables of hashes that are not objects.
- `Archive.plan` falls back to the next cheapest option only before building; a build that
  fails verification mid-stream is an error. Materializing small objects would allow retry.
- `cpio` analyzer reads padding between concatenated archives 4 bytes per `ReadAt`.
- A streamed zip member with a data descriptor is read ahead until its descriptor, and falls
  back to random access past 64 MiB (`maxDescribed`, and the pass's `maxPending`), or if the
  descriptor has no signature. Go's `zip.Writer` describes every member it compresses itself:
  large members of such zips are read three times. Inflating a deflated member as it passes
  would find its end without holding it; stored ones still need the descriptor.
- Streaming ingest's overflow paths are untested: past 1,024 held scratch copies, members are
  re-read after the pass, and the 64 MiB limit on bytes pending a head decision.
- Children not readable at offsets are spooled as they are hashed, stored or not: ext4's
  metadata (built by a scan), zipcrypto's plaintext (a stream cipher), deflate's plain text.
  A streamed one is spooled too, though it is then stored by its recipe: only the fallback
  and the alias workers read the spool.
- fsstore leaves a large blob's file behind when its adoption never commits, or a busy
  checkpoint defers removing a deleted one: rowless garbage until the same content returns.
  Sweep it, ruling out another process's uncommitted adoption first.
- Tune the cascade's constants (delta.go: `contentSimilar`, `sizeRatio`, `deltaWorth`)
  on the ground-truth pairs as that set grows. `contentSimilar` 0.02 only turns away a
  base found by content with exactly two minima in common in one band (2/128): one band
  key shared means at least that.
- Edits denser than 32 bytes spoil both signatures; same-path bases are not gated, so only
  bases found by content are missed that way.
- Small edited text files: zstd-patch@1 made patches 10–20% smaller than hdiffpatch@1
  (3–60 KB of source and Markdown, a few hundred bytes each); for targets under
  `screenMin` pack could encode with both and keep the smaller.
- Pairs over the delta memory budget (about 600 MB each at 4 GiB) are not encoded:
  HDiffPatch's stream diff (`hdiffpatch.DiffStream`, about 35 MB, patches about twice the
  size) could take them, or pack could run them alone over budget.
- OpenMP's idle threads spun 754 s (5%) of the pack in `sched_yield`, with
  `KMP_BLOCKTIME` at 1 ms; 0 slowed some diffs by half. Measure again on pack.
- The trial ingest peaked at 8.9 GB RSS (5.2 GB on 2026-12-13): take a heap profile.
- `hdiffpatch.Diff` holds the patch twice while it is handed to Go (C++ vector, then a Go
  copy); writing it straight into Go-allocated or C memory would save one copy.
- Signatures are computed by `pack`. The alias step (aliases.go) reads every new object
  once, off the read pass: sign them there (`minhash.Hasher` takes the bytes as they stream).
- Ingest's deltas (`--deltas`) still look only at the same path; the band index could
  supply candidates there too.
- Delta memory counts only delta chains in building a base (`buildMemory`); a base built
  through other ops is assumed to stream. The budget leaves out the process's own ~60 MB
  (a 48 MB pair budgeted 390 MB peaked at 464 MB RSS).
- Pack records a blob searched in vain under a key of its bases, one more key each time they
  change; nothing prunes the old keys short of gc forgetting the object.
- Low priority, no ext2/3 image seen yet: go-ext4 refuses images without extents (ext2/3) in `NewSuperblockWithReader`, though it
  can read block-mapped files. Relax that gate so `analyze/ext4` covers them; add rows to
  `TestIngestRebuild` (`-t ext2`, `-O ^extent,^64bit`).
- go-ext4's `BlockRuns` looks up each block separately: 0.5 s of a 3 GB image's 32 s
  ingest. Walking extents would make it proportional to extents.
- `analyze/ext4` accepts a PNG now and then on the 2-byte superblock magic alone; check
  more superblock fields before trying it.
- sqliteblob skeletons (UFI_MD: 120 MB, ~25 MB zstd) delta to ~70% of themselves between
  releases, so pack keeps them whole (UpdateDate, record headers, size prefixes and the PK
  index change). The UFI databases rebuild byte-exact from their rows instead (spike:
  `spike/sqlreplay` on branch worktree-agent-a4d52926a3e51448e, ca40df7): page_size 4096,
  auto_vacuum=incremental, secure_delete=on, CREATE TABLE, every row inserted in rowid
  order in one transaction ("A" files, change counter 2), then VACUUM INTO ("B" files);
  only header offsets 24, 40, 92, 96 differ. modernc.org/sqlite reproduced all six samples.
  A `sqliterows` op of inputs [blobs (sqliteblob's, so pack's blob deltas carry over),
  rows (non-blob columns in rowid order, column-wise)] would leave 0.7-1 MB a UFI_MD file
  instead of a 24 MB skeleton, delta 0.1-1.1 MB between releases: ~23 MB a file a release.
  Costs: the build is one SQLite connection, 5.3-5.7 s for md1428B against 2.7 s for
  sqliteblob@1; ingest adds a rebuild to compare, falling back to sqliteblob@1; the layout
  rests on SQLite's b-tree code being deterministic, so the op pins the SQLite version
  and a go.mod bump needs a golden check. sqldiff's outputs (SQL, changesets, RBU) are
  larger than the targets and never rebuild byte-exact; row-keyed blob deltas lose to
  hdiffpatch (109 vs 89 MB on md1428): content moves between keys.
- Pack's probe turned away UFI_MD 6_17_24 -> 6_17_25's sqliteblob blobs ("kept 1.11 of
  its slices", sim 0) though a full hdiffpatch diff of them is 39% of the target: check the
  probe on targets whose content moves far.
- zipvfs residues are stored by `Raw`, with no path, so pack never deltas them (2.5 MB a
  file); emit them as children with a kind, as sqliteblob's skeleton is.
- `analyze/zipcrypto`'s password search is confirmed on synthetic and Info-ZIP archives and
  on a real update package (three traditional-cipher members, none opened by
  the wordlist on hand). Still untested: a member a `--secrets` password actually opens, and
  `--search` against a real member whose password is short enough to recover.
