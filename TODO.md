# TODO

## Do now

Ranked by expected time saved on map-heavy packages (JW.EUR.ccIC.001.031: a 40.8 GB map
tar of 297 ZIPVFS databases ingested in 22 min, then its aliases ran 10+ min more). Profile
the next map package (`PROFILE='*navi_*'`) before 4-6: their order is an estimate.

1. Large deflate streams, after the parallel analysis (c5b6daf; not yet measured on the
   trial server, where in-order analysis was one parse thread at ~55 MB/s):
   a. rapidgzip prints to stderr on a stream it cannot decode (std::cerr): route its
      messages to the log, or silence them.
2. Library observability and steering:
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
3. Decide: the tree writes a full copy of every compacted object (each ZIPVFS map
   database, built from its recipe, ~25 GB a release, and a verify's time on every ref
   set). Placeholders by default with an opt-in to build, follow --effort, or a FUSE tree.
4. Aliases of a large streamed child are taken after its ingest, from its scratch copy
   (pinned within `alias-pin`; past it, rebuilt): 41 GB read again for the map tar. Hash
   it in passing instead, every kind but git-sha1/git-sha256, which need the size first.
5. A streaming zipvfs analyzer (page map, then slots in file order) so tar members need no
   scratch copy: ~25 GB of scratch writes and reads a release.
6. Hand sqliteblob zipvfs's plain database in memory rather than spooled (~580 MB a
   UFI_MD, ~4.6 GB at -j 8): ~30 GB of scratch I/O a release, partly absorbed by the page
   cache.

## Ranged builds

Goal: serve bytes [off, off+n) of an object without building everything before it, so that a
library can answer HTTP range requests and resumed downloads. `Archive.OpenRange` and the
`Ranged` interface are built and merged (c678f1e), as are `BuildRange` for `splice@1` and
`blockmap@1` (via `CopySegmentsRange`); every other op falls back to building from its
start and discarding the prefix. A range near the end of JW.EUR.ccIC.001.029's 39.4 GB map
gzip costs the whole ~12 min rebuild; with ranges it should cost one preflate frame
(64 MiB of plain text) plus its warm-up. Do the remaining steps in order: each is usable
alone, and every unconverted op keeps falling back.

1. preflate (the hard step, and the one that decides whether maps can be served by range).
   a. Frame index, recorded at ingest. For each frame of the corrections stream (framed
      as uvarint plain length, uvarint corrections length, then the bytes; see
      `readFrames` in ops/preflate/cgo.go), record:
      - the frame's start and end in the plain text;
      - its start in the DEFLATE OUTPUT stream, in bits (frame 0 at bit 0; the coordinate
        [off, off+n) is measured in);
      - the `skip_bits` low bits of the byte holding the boundary. These belong to the
        previous block and cannot be recreated without the previous frame;
      - the boundary byte from the ORIGINAL stream (its low `skip_bits` bits are what a
        resumed recreator emits first); the analyzer parses the stream so it has it;
      - the corrections record's offset and length in the corrections stream (the framed
        record, not the payload — the output-stream bit offset says nothing about the
        corrections stream's layout);
      - stream level: `position_determined` (warming a predictor from plain text is
        proven only for these streams; false → fall back to building whole) and the
        recreated stream's padded output size (the last frame's end sentinel: a frame
        owns the bytes whose last bit it emits, and the last block pads itself to a
        byte).
      A frame `i` owns output bits [DeflateBitStart(i), DeflateBitStart(i+1)); a byte
      shared by two frames (an unaligned boundary) is owned by the later one, which
      completes it. Analysis knows all of it as it emits each frame: both `stream` in
      analyze/deflate and `parallel` (each group's start is a `rapidgzip.Checkpoint` with
      Bit and Plain). Store the index as a third input (`preflate@2`): `Check` must accept
      three inputs (it currently requires `params=="{}"` and two inputs, and a rebase
      cannot add an input). Choose the @1 compatibility policy before implementing: keep
      `preflate@1` registered alongside `@2` (leading option), or bump and rescan, or
      drop @1 (pre-release: no migration — old @1 objects are refused). Regenerate
      ops.lock as a separate step.
   b. Fork (../preflate-rs, commit on main, push when asked): make
      a resumed recreator public. `RecreateStreamProcessor::resumed`
      (preflate/src/stream_processor.rs:965, added in 1ca36a3 for the validator of
      resumed analysis) already starts from a warmed predictor, a dictionary and the
      pending boundary bits. Add a public constructor that warms a predictor from a
      lead-in, as `PreflateStreamProcessor::warm` does for analysis.
      - The lead-in is the INITIAL slice fed before the first frame, not the retained
        dictionary: it must be at least `WARM_UP_BYTES` = (1<<15)+2*MAX_MATCH+16 = 33300
        bytes (stream_processor.rs:1206) unless the range starts at the stream start.
        The 32 KiB `shrink_to_dictionary` cap is retained history, not a lead-in rule.
        4 MiB is the analysis default (`ParallelLead`).
      - Warming from plain text is proven only for position-determined streams
        (`oracle::position_determined(&params)`); gate on it and fall back otherwise.
      - It needs the stream's parameters, which frame 0's corrections carry
        (`ReconstructionData`, pub(crate)); the constructor parses the envelope and
        returns frame 0's decoded inner corrections payload (the raw record is an
        envelope, not a payload). `resumed` already queues the boundary byte's pending
        bits first.
      - Expose it through ops/preflate/ffi (lib.rs, preflate_ffi.h) as analysis was
        (`pf_analyzer_resume`/`pf_analyzer_warm`), and pin the new rev in ffi/Cargo.toml.
        Feed/finish reuse `pf_recreator_feed`/`pf_recreator_finish`/`pf_recreator_free`
        over a resumed handle; for Resumed, the last block pads itself so no tail
        emission is needed.
      - Spike first: the open question is whether `warm_up_dictionary` (plain lead-in —
        what parallel recreation already uses) reproduces the analysis-side predictor
        state byte-exactly, on both position-determined and other streams. A resumed
        build cannot parse the compressed lead-in (it IS the output), so the strong
        `warm_up(blocks)` state is unavailable.
      - Add a test beside `verify_resume_matches_sequential` (stream_processor.rs:2187).
        For each chunk k of its samples, recreating from k with a warmed lead-in must give
        exactly the sequential recreation's bytes from chunk k on, including the partial
        first byte, an unaligned boundary (skip_bits != 0), `first == 0`, a range ending
        on and starting on a shared boundary byte, and a byte holding multiple frame
        starts; and a range reaching the end must be byte-complete.
   c. `preflate.Op.BuildRange`:
      - binary-search the index for the frames owning the bytes of [off, off+n) — frame
        i owns the bytes whose last bit it emits, frame i+1 owns a shared unaligned
        boundary byte, and a byte may hold more than one frame start;
      - `OpenRange` the plain input from (first frame's plain start − lead) to the last
        frame's end, and the corrections for those frames plus frame 0's header;
      - warm the predictor, recreate those frames, prepend the pending bits to the first
        byte, then trim to [off, off+n): the resumed stream starts at the boundary byte,
        so skip (off − boundary byte offset), copy n, stop after frame `last` and
        discard the pending partial bits (a range reaching the end is byte-complete:
        the last block pads itself).
2. zipvfs and sqliteblob.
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
     assumption. Building the plan reads every piece's header; cache it (step 4).
   - sqliteblob: `Op.ReaderAt` already reconstructs page by page (`makePlan`,
     `cell.first`..`cell.last`, `plan.cuts`); `BuildRange` delegates to it and copies
     [off, off+n) — a page needs every cell overlapping it, so a range pays for its
     edge cells in full. `makePlan` reads the whole skeleton; cache the plan. `Env` is
     `CreateTemp` only, so the cache is package-side keyed by (skeleton hash, params,
     size), or `Env` is extended deliberately.
3. Verifying a range. A range cannot be checked against the whole object's identity hash:
   a range verifier binds the stored tree to the store DB's record (the trust anchor), and
   defends against blob swaps and corruption, not recipe tampering.
   - With blake3 (the default `HashAlgo`, hash.go:49), use Bao-style verified streaming:
     store an outboard tree at ingest (about 0.1% of the object at 64 KiB chunk groups)
     and check any range against the stored root — a separately stored root, not the
     identity hash itself (a blake3 object's identity hash is blake3(content), not the
     tree root).
   - With sha256, store a table of per-chunk hashes instead.
   - Verify and serve fused from one buffer: each covering chunk is read, validated
     against its node, then its overlap with [off, off+n) emitted from the same buffer —
     no second unchecked read of a range. A chunk hash covers the whole chunk, so an
     unaligned edge validates the full covering chunk.
   - Clamp the final chunk to the object size: its length is min(chunkSize, size −
     chunkStart) and its hash covers exactly those real bytes, not a padded buffer. An
     empty clamped request short-circuits before any chunk is expanded or read.
   - Record the tree or table AT INGEST, when the bytes are first available — not in the
     alias pass (aliases are optional, so an alias-pass record would be missing for most
     stores). Until then `OpenRange` serves unverified bytes and must say so in its doc
     comment.
4. Caches. Neighbouring ranges repeat the same lead-ins, plans and edge cells. Add a
   per-archive LRU, bounded by bytes, of built preflate frames and of sqliteblob and zipvfs
   plans, keyed by node hash plus frame or page, and including the op version in the key
   (a pre-release bump like preflate@2 must not hit a stale cache). Then a resumed
   download costs one frame, not a warm-up every time. The module has no LRU dependency:
   add one deliberately or write the ~40-line LRU. Caching is performance-only:
   correctness must hold with caches off; test both.
5. Tests, as rows of existing tables. In TestIngestRebuild (builtin/ingest_test.go:317)
   and TestAnalyze (analyze/deflate), add the invariant: for random (off, n), including
   0, size−1, the edges of every segment and frame, and n crossing them, `OpenRange` gives
   exactly `Build`'s bytes [off, off+n). Run it with the ops' `BuildRange` used and
   bypassed. The core-API half is covered: `TestOpenRangeRandomInvariant` and
   `TestOpenRangeRangedEqualsFallback` (range_test.go). For preflate, frames are 64 MiB of
   plain text and their output offsets are the frame index's (do not hardcode an offset);
   the 100 MiB synthetic cases are fast enough. Mutation checks that must fail:
   - an index entry off by one bit;
   - dropped boundary bits;
   - a lead-in shorter than `WARM_UP_BYTES`;
   - a segment cut one byte short.
   These are caught by the byte comparison against `Build`; the verification layer adds
   detection of stored-blob corruption or swaps, not of a wrong index or lead-in.

Findings from reviewing adfc1c3 and 3cf615d, verified against c955cc3 (2026-12-15):

1. Confirmed; fixed in de5f46e. A fragmented layout costs more than not implementing BuildRange.
   `cutSegments` merges only pieces adjacent in the input; every other piece gets its
   own `OpenRange`, and `nodeInput.OpenRange` (archive.go:694) starts a fresh build each
   time. `CopySegments`
   keeps one stream per input (segcopy.go:23, `st[sg.Input]`) and spills re-reads to
   scratch, so a blockmap over a rebuilt input with 500 fragments, a range over 200 of
   them, is 200 builds -- worse than the non-Ranged fallback (archive.go:379), which
   builds the output once. Memoize per input within one `CopySegmentsRange`, or drop to
   `ReaderAt` for an input already opened more than once. This is the one that changes
   the design.
2. Confirmed; fixed in 077c5dc. Nothing checks that a Ranged op wrote the n bytes it promises. op.go:66
   states the contract, but `buildRange`'s Ranged branch (archive.go:365) returns as soon
   as `BuildRange` returns nil, so a short write ends the pipe and the reader sees a clean
   EOF. `CopySegmentsRange` checks per piece (segcopy.go:123), but a hand-written op has
   no such guard. Count what `w` received and error unless it is n. The count also catches
   an over-write, which now only inflates the `taskWriter`'s progress past its total.
3. Confirmed; fixed in 73f8568. blockmap's `BuildRange` re-reads the whole runs input
   on every range request. `Layout` -> `resolve` -> `readRuns` (blockmap.go:216) does
   `Open` plus `ReadAll`, so a runs input that is a built object is rebuilt in full per
   request -- what Ranged's doc says it avoids. `buildRangeFromRuns` (blockmap.go) now
   binary searches the runs input's `ReaderAt` and reads only the runs overlapping
   `[off, off+n)` (`readRunAt`, `segments`); `TestBuildRangeReadsOnlyTheRunsItOverlaps`
   checks a one-run range reads in O(log n) calls. The per-params+input cache (step 4)
   remains for repeated ranges over a large runs input.
4. Confirmed; fixed in 077c5dc. Correction of c955cc3 stands; its file list is incomplete. Off-by-one
   clamp. `inlineInput.OpenRange` (archive.go:650) guards `off >= len(b)` and
   then takes `min(off+n, len(b))`: with off > 0 and n near MaxInt64 the sum wraps and the
   slice bounds panic. `objectInput.OpenRange` (ingest.go:1030) is fine: it takes
   `min(n, size-off)`, never sums `off+n`, so its `SectionReader` limit is always at or
   above `off`. Clamp the length before adding, in `inlineInput.OpenRange` and in every
   test input sharing the pattern -- five, not two: `input` (ops/aescbc/aescbc_test.go:23),
   `bytesInput` (ops/blockmap/blockmap_test.go:217), `onDemand`
   (ops/blockmap/blockmap_test.go:252), `sliceInput` (range_test.go:351) and `countInput`
   (range_test.go:374). The fix is `b[off:off+min(n, int64(len(b))-off)]`.
5. Hardening, not a live bug; fixed in 077c5dc. `CopySegmentsRange` (segcopy.go:134) returns nil after
   writing fewer than n bytes when the segments leave a gap. Current Layout ops cannot
   leave one: `splice.Check` rejects `n <= 0` and enforces `total == size`
   (splice.go:46-73), and `blockmap.Layout` tiles `[0, size)` exactly, zeros filling gaps
   (blockmap.go:142-170). But `CopySegmentsRange` is exported: a future Layout op with a
   gap would silently write short. It already validates off and n, so check that the
   pieces sum to n.
6. Confirmed, dead code; dropped in 077c5dc. The `pOff == pEnd` branch (segcopy.go:158) is unreachable: the
   guard at :153 skips segments wholly outside the range, and `splice.Check` and
   `blockmap.Layout` both reject n <= 0. Drop it, or support zero-length segments on
   purpose.
7. Confirmed, latent; fixed in 4a63bb1. `buildRange` (archive.go:361) dereferences
   `node.recipe.Op` without the guard `runInner` gained at :523. It holds only because
   `openRange` sends every recipe-less node to `openStored` (:336) -- the recipe-less
   kinds are exactly `held` (archive.go:207) and `blob` (:209). Matters once a node kind
   with no recipe can reach `buildRange`. `buildRange` now errors on a nil recipe.

Checked and sound, no action:

- No goroutine leak from an abandoned `pipeRange` reader: `pipeReader.Close`
  (archive.go:718) closes the `PipeReader` -- unblocking the writer with
  `io.ErrClosedPipe` -- then waits on `done`. Same contract as `Open`, and
  `CopySegmentsRange` closes every piece, ahead-opened ones included, via its defer;
  a piece whose copy fails or reads short is closed by the piece loop itself
  (segcopy.go, `TestCopySegmentsRangeClosesPieceOnCopyError`).
- `rangeWriter`'s slice arithmetic is correct, and its `off+n` cannot overflow:
  `openRange` clamps first (`off < size`, `n >= 1`).
- `cutSegments`' merge condition is safe: same input implies same `Stored()`, and
  adjacency is tested within the input.
- Test coverage is adequate: `TestOpenRange` over stored/cat/splice objects,
  `TestOpenRangeStopsTheBuild`, ahead-window tests overriding `BuildAhead`, and
  `TestOpenBigBlob` for the `runInner` fix; plus `TestOpenRangeCatchesASwallowedRefusal`,
  `TestOpenRangeChecksWhatWasWritten`, `TestLimitWriter*` (limitwriter_test.go: offered
  count, forwarded count, over-flag, short write, remembered downstream error),
  `TestCopySegmentsRangeClosesPieceOnCopyError`, and
  `TestBuildRangeReadsOnlyTheRunsItOverlaps`.

Additional review of 73f8568 (branch HEAD; range code) — all fixed in 73f8568, kept
for the record:

- Fixed in 73f8568: blockmap's `BuildRange` re-read the whole runs input per range;
  `buildRangeFromRuns` binary-searches the runs input's `ReaderAt` and reads only the
  overlapping runs (`readRunAt`, `segments`).
- Fixed in 73f8568: the fragmented-layout re-read (finding 1): `cutSegments` merges
  only pieces adjacent in the input; `CopySegmentsRange` keeps one stream per input
  and spills re-reads to scratch.

The review block above:

- Fixed in 73f8568: a failed or short piece copy leaked its reader (`p.r = nil` before
  the deferred close); `CopySegmentsRange` now closes it unconditionally.
- Fixed in 73f8568: `limitWriter` remembers the first downstream write error and
  `verified` refuses on it, so a non-sticky writer cannot let a swallowed error pass by
  accepting later bytes.
- Fixed in 73f8568: blockmap finding 3 above.

## Do later

- A pack with nothing new still took 116 s on the trial store: 53,617 blobs skipped at
  ~2 ms each (paths, tried keys, signatures looked up one at a time). Batch the lookups.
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
