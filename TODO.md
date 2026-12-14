# TODO

## Do now

Ranked by expected time saved on map-heavy packages (JW.EUR.ccIC.001.031: a 40.8 GB map
tar of 297 ZIPVFS databases ingested in 22 min, then its aliases ran 10+ min more). Profile
the next map package (`PROFILE='navi_*'`) before 2-4: their order is an estimate.

1. Library observability and steering:
   a. Typed events through `WithObserver(func(Event))` (Phase, Progress, Stored, Rejected,
      Delta); slog becomes one observer; a channel adapter that drops when full, counted.
   b. `Archive.Status()`: operations in flight (kind, object, done/total, started), slots
      and memory budgets in use.
   c. Short batches: an ingest holds `fsstore.Batch` for a whole file (checkpoints commit
      but keep it), so pack's commits wait behind it; background work cannot interleave.
   d. Priorities: foreground (ingest, verify, get) and background (pack, compact, aliases,
      rescan) in the context; one scheduler of CPU slots and memory, foreground first
      (generalizing the alias pool's idleGate); `Pause`/`Resume(Background)`; background
      stops only at safe points (between pairs, blobs, objects).
   e. `reassemble serve`: one archive taking ingest/pack/compact requests across processes,
      with status and pause/resume.
2. Decide: the tree writes a full copy of every compacted object (each ZIPVFS map
   database, built from its recipe, ~25 GB a release, and a verify's time on every ref
   set). Placeholders by default with an opt-in to build, follow --effort, or a FUSE tree.
3. Progress records for the alias step (`aliases`, and ingest's alias tail): the one long
   pass still silent; the rest report (aa15170).
4. `--debug-addr` (127.0.0.1 by default, reached by an SSH tunnel): net/http/pprof and expvar,
   to profile a running process; pprof labels per analyzer and op.
5. Aliases of a large streamed child are taken after its ingest, from its scratch copy
   (pinned within `alias-pin`; past it, rebuilt): 41 GB read again for the map tar. Hash
   it in passing instead, every kind but git-sha1/git-sha256, which need the size first.
6. Read a large top-level file once: today it is hashed, read by early aliases, inflated
   and read by preflate, partly from disk (217 GB read in the map tar's first 5.5 min,
   much of it scratch rereads). Hash it during decomposition and check it is stored after.
7. A streaming zipvfs analyzer (page map, then slots in file order) so tar members need no
   scratch copy: ~25 GB of scratch writes and reads a release.
8. Hand sqliteblob zipvfs's plain database in memory rather than spooled (~580 MB a
   UFI_MD, ~4.6 GB at -j 8): ~30 GB of scratch I/O a release, partly absorbed by the page
   cache.

## Do later

- A pack with nothing new still took 116 s on the trial store: 53,617 blobs skipped at
  ~2 ms each (paths, tried keys, signatures looked up one at a time). Batch the lookups.
- Pack chains blobs sharing a path key, each waiting for the one before (schedule): map
  tiles, whose number is in their directory (`PREBUILT/6_30_20/UFI_NETWORK.db`), all share
  one key, which serialized the tail of the EU trial's pack, two pairs in flight. Tiles of
  one release are not each other's bases (they share nothing by signature, and are now
  screened out), so the chain only costs parallelism.
- Remember proven row blobs and pages across ingests (keyed by hash and zlib settings):
  a release's databases recompress only what changed. 97% of UFI_NETWORK blobs are
  unchanged between releases, UFI_MD's mostly change. Sized: ~100M entries a release,
  16 bytes each to rule out a false hit (one skips a check), ~1.6 GB of index a release
  for maybe 15-20% of a later release's map ingest: not worth it as is.
- Before the first release: reset every op and analyzer version to 1 (bumped meanwhile on
  each behavior change so the trial store keeps working; `deflate` is at 6) with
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
- Low priority, no ext2/3 archive seen yet: go-ext4 refuses images without extents (ext2/3) in `NewSuperblockWithReader`, though it
  can read block-mapped files. Relax that gate so `analyze/ext4` covers them; add rows to
  `TestIngestRebuild` (`-t ext2`, `-O ^extent,^64bit`).
- go-ext4's `BlockRuns` looks up each block separately: 0.5 s of a 3 GB image's 32 s
  ingest. Walking extents would make it proportional to extents.
- Run pack on a real vendor pair of releases: navigation map members (200–620 MB) are now
  within reach at the default budget; check peak RSS against `PackReport.MemoryPeak`.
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
  on a real vendor `update.bin` (three traditional-cipher members, none opened by
  the wordlist on hand). Still untested: a member a `--secrets` password actually opens, and
  `--search` against a real member whose password is short enough to recover.
