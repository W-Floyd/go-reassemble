# TODO

## Do now

Ranked by expected time saved on the trial packages (2026-12-18, logs-20261218-143832, a
fresh store): ingest 213 + 120 s, pack 2,466 s (26.9 GB peak at --mem 32G), pack again 24 s,
verify 57 s, aliases 357 s; the store 28.0 GB for 90.0 GB of input, the second release adding
~3.6 GB net. Not yet in that binary: stored anchors (pack anchored every pair, 14% of its pair
time), the anchor cut (0.25: ~3 min of pack's wall time), the anchor index for finding bases,
pack's ready queue by critical path (it ended on one 940 MB diff with 15 workers idle),
verify's pooled frame buffers. A third release's ingest (2026-12-17) was 427 s, 402 s of it one
40.8 GB tar.gz (analysis alone 243 s at 20 groups).

1. Run the trial with chunked deltas (a8ee545, targets from 256 MiB) and compare with
   logs-20261218-153858 (stored anchors, anchor cut 0.25, bases by content alone, critical
   path first): pack 1,948 s against 2,466 s (signing 267 s, an unlogged 95 s finding bases,
   deltas 26m21s), 4,204 deltas, 25.39 GB freed for 1.36 GB: 0.43 GB less saved than the
   2026-12-18 run, where the cut table predicted 133 MB. Content search proposed the path's
   base for 10,479 of the 10,484 MB path-placed deltas saved, and found 180 more (932 MB).
   The cut dropped 5,077 pairs, against 2,023 then: content search proposes up to 6 bases
   to the path's 1. A run at --tune anchor-cut=0 separates the cut's loss from base choice.
   Pack again took 110 s (21 blobs searched again, 2 deltas), from 24 s. Ingest 189 + 122 s,
   verify ~60 s, aliases 363 s; the store 28.9 GB (du).
2. Re-time that third release with preflate-rs bceb911 (pinned in 2e97f43), which skips stored
   blocks rather than hashing them byte by byte: +36% analysis, +53% recreation on a stream 73%
   stored, corrections unchanged. At least 56% of its 40.8 GB stream is stored blocks.
3. Pack: 26% of each pair's time is outside the diff (store reads, `AloneSize`). Log each
   pair's read, alone-size and diff times, then overlap them with the diff. (Rejecting
   hopeless pairs sooner is the anchor cut.)
4. Aliases took 357 s, from 286 s, reading 164 GB in 54,270 objects: find out why.
5. Pack finds a base for a target of screenMin (64 KiB) or more by content only, and content
   search sees only signed objects, also screenMin or more: such a target never takes a
   smaller base. A 64 KiB file whose next release is 93 bytes smaller became no delta, the
   newer one a delta of it instead (found writing TestBrowse). Let a signed target take its
   path's unsigned peers too, or sign below screenMin.
6. Chunked deltas: a chunk whose patch comes out poor (against its alone size) while its
   anchors found other shift groups is diffed again against the top four groups' windows.
   On the trial's 15 whole deltas from 16 MiB (_scratch/winvariants), four windows took the
   chunked total from 114.2 to 95.4 MB against 86.9 whole, one 63 MB target from 2.21 MB to
   0.26 (whole 0.27); three scattered targets reach whole only against the whole base. Only
   poor chunks pay the second diff and the wider base read, which multiplies frames decoded.
7. Library observability and steering:
   a. hdiffpatch's diff has only its expected time: an atomic counter in its match loop
      (vendored `_search_cover`, run on several threads, several diffs at once), polled
      from Go, would give it a real one. Ops served at random (sqliteblob's `Random`)
      report nothing.
   b. Priorities: foreground (ingest, verify, get) and background (pack, compact, aliases,
      rescan) in the context; one scheduler of CPU slots and memory, foreground first
      (generalizing the alias pool's idleGate); `Pause`/`Resume(Background)`. Two stops
      for background work, so optional work never holds up a shutdown: graceful, at the
      next safe point (between pairs, blobs, objects), keeping what is done; and hard, at
      once, abandoning work in flight (an ingest's optional alias kinds, a diff mid-way),
      leaving the store as the last commit left it.
   c. `reassemble serve`: one archive taking ingest/pack/compact requests across processes,
      with status and pause/resume.
   Neither is needed for processes to share a store: batches commit every second and free the
   write lock between commits, so writers queue (up to 10 min) rather than fail. Within one
   process, batches still run one at a time (`fsstore.Batch`'s batchMu): a pack waits out
   an ingest in the same process.
8. Decide: the tree writes a full copy of every compacted object (each ZIPVFS map
   database, built from its recipe, ~25 GB a release, and a verify's time on every ref
   set). Placeholders by default with an opt-in to build, follow --effort, or a FUSE tree.
9. The aliases step rebuilds a large preflate object to read it: the 40.8 GB tar.gz's took
   667+ s, the step's whole tail. A copy (copies.go) would make it a file read, but the step
   also proves what it builds, so it plans without them: only objects already proven may.
10. A streaming zipvfs analyzer (page map, then slots in file order) so tar members need no
   scratch copy: ~25 GB of scratch writes and reads a release.
11. Hand sqliteblob zipvfs's plain database in memory rather than spooled (~580 MB a
   UFI_MD, ~4.6 GB at -j 8): ~30 GB of scratch I/O a release, partly absorbed by the page
   cache.

## Data loss

What the review of 2026-12-26 found and left, most urgent first. Each needs a failure or
a mistake to happen.

1. A power loss on macOS: SQLite syncs by plain fsync (`fullfsync` and `checkpoint_fullfsync`
   are both off), which the disk's cache may reorder, though blobs' files get F_FULLFSYNC. The
   index could be damaged, or lose a commit whose files were destroyed after it. Time ingest
   with `checkpoint_fullfsync` first: the commits themselves need not be durable.
2. A power loss just after a store's first blob under a new prefix: `place` makes the directory
   in `blobs/`, and only the directory itself is synced, not `blobs/`, so the row could outlast
   the file. At most once a prefix, so early in a store's life. Sync the parent when made.
3. Both a provisional recipe and the bytes kept for it wrong: reads fail, both are kept, and an
   ingest of the file finds it stored, so repairs nothing. Have Verify move both to trash. Takes
   two faults in one object.
4. Library callers only: a reader ingested in place without a `Stat` is not checked for changes
   meanwhile, and a recipe of the changed bytes may be stored. The CLI passes files. Closing it
   means hashing the members' bytes against the container's.
5. A tree's files are hard links to store blobs, 0444: root, or a chmod, edits the blob through
   one. Verify finds it. Copies or reflinks would close it, at the cost of space or portability.

## Copies

1. Fill them from trash: what was decomposed before copies were kept is there for the
   retention, and `cache warm` rebuilds it instead (27 core-minutes for 1.77 GB of LZMA).
2. Pack's delta bases and rescans' reads could use them where the result is hashed anyway.
3. Estimates are the ops' own: `lzma@1` says one core's speed whatever the machine. Measured
   speeds (docs/plan.md, "Measured costs") matter once an op is near the 20 MB/s cut.
4. A process sees another's new copies only once reopened, nor counts them in `WithCopies`; the
   archives of one `Store` share theirs.

## Ranged builds

`Archive.OpenRange` serves bytes [off, off+n) of an object without building what comes before
it. Ranged: `splice@1`, `blockmap@1`, `preflate@1` and `rankflate@1` (frames and chunks from
their indexes), `zipvfs@1` (only the pages a range's images hold) and `sqliteblob@1` (page by
page, a range paying for its edge cells whole). A per-archive LRU (`WithRangeCache`, 256 MiB)
keeps parsed range tables, preflate frames, rankflate chunks and zipvfs/sqliteblob plans,
scoped by recipe ID. Left:

1. Mutation tests as rows: dropped boundary bits, a segment cut one byte short. Done by hand
   for the caches and the new BuildRanges (each caught by `optest.RandomRanges`), not kept.
2. sqliteblob edge cells: a range rebuilds every cell with a cut on its pages, and the next
   range rebuilds the same edge cells. Keep made cells in the cache.
3. A range's first read of a frame rebuilds it whole: ~18-20 ms for a 4 MiB preflate frame,
   ~28 ms for a 1 MiB rankflate chunk (through an archive, with its 256 KiB groups), paid
   again by random reads over more of them than the cache holds. A stream with a block past
   4 MiB is framed at 64 MiB (~180 ms a frame), one not position-determined rebuilds from
   its start.

## Mount

`reassemble mount` (docs/mount.md). Left:

1. Never run on macOS with macFUSE; nor through a power loss, a full disk, an ingest that fails,
   or with files of many GB.
2. `tree` directories are not brought up to date after its ingests and packs, as those of `ingest
   --ref` and `pack` are (`syncTrees`).
3. No `--pack-mem`: its packs may hold 4 GiB for diffs, `pack`'s default.
4. `drops.next` looks at every file waiting to find the next: slow from tens of thousands. A heap.
5. Reads through it get no priority over its ingests and packs (Do now, 7b).
6. Browse's page loads Tailwind and Alpine from a CDN, on admin's origin: embed them.

## Do later

- `TestRescanAtOnce` fails 7 runs of 160 ("92 blobs and recipes, unlike the 91"): perhaps
  `holdSource`, finding an object held, stores its bytes whole after the holder's proof let them
  go. They are a blob nothing needs; nothing is lost.
- An archive goes on counting against `WithProofHold` the bytes of a recipe another process
  disproved, until reopened: its entry cannot be told from one of a batch not yet committed.
- Upstream the HDiffPatch fork's search speedup (dd68b3a), after the over-read fix lands
  (sisong/HDiffPatch#460). Branches on the fork, based on that fix: `lower-bounds-batched`
  (e28790b, with the batched path's over-read fix) and `range3-table` (cee8ef5). hdiffz -m on
  an M-series, go1.23.12 -> go1.27.4 darwin-arm64 toolchains tarred (228 -> 233 MB): master
  23.8 s / 8.0 s (1 / 8 threads), batched 26.5 / 8.0, + table 22.4 / 7.3 (+90 MB RSS); patch
  sizes equal. The gain needs a base whose SA misses cache: measure a public pair of 1 GB+
  (two kernel source tarballs) before opening PRs.

- Files of zlib streams among other bytes (`zlibseq-scan@1`): decomposing replaces the blob, which
  pays only once a similar file is packed against it. A survey of a store's files of 2 MB and up
  (2026-12-27) found ~105 GB in ~300 files that are such streams nearly end to end, and ~22 GB
  more that are 30-50% streams. Measured on 16 cores, streams of a few KB:
  - Alone it saves little: level 6 streams, 1.4 GB, are stored at 0.959 of their size, 67 MB at
    0.999; level 1 streams, 2.0 GB, at 0.929. A 1 MiB range takes 18-40 ms, the blob's under 1.
  - Two releases of the 67 MB one pack from 134 MB to 71, and to nothing less than 134 whole. One
    pair tried: measure a pair of the larger ones, and of level 1.
  Left:
  - Parked: keep the blob, and note beside it that it could be decomposed and at what measured
    cost (in the tried key), its plain text not stored but a decode view of it. Pack compares
    the plain text of files so noted, and where two are similar decomposes them, each blob going
    once its recipe is proven; a file with no such pair keeps its fast reads. Pack would have to
    sign views and use them as bases: it does stored bytes only. Worth it if, once a real store
    is rescanned and packed, many of these files have no pair, or their reads are too slow.
  - Streams that inflate past 64x (`maxRatio`) are left whole. One such file, 185 MB, inflates
    292x, and its plain text at the store's zstd is ~1.4% of its streams in the windows looked at:
    a bound that lets it by without letting a bomb.

- go-rankflate's Go fast-encoder model (7e4e351): 1.27 streams cost 220 B
  whole but 45 KB at 1 MiB chunks (0.55%; 1.26.5: 3 KB), since a chunk's warm start from the 32
  KiB window leaves the 1.27 scan out of phase for 1-4 pieces (~1.5 KB a chunk). A bigger
  window or the phase alone does not converge; a token-driven table tracker was inexact (the
  encoder skips probes right after a match that the port misses, e.g. 369599 and 369601 after
  the match at 369595 in `.debug_info`). Port the post-match scan exactly, checked by table
  writes against the encoder on whole streams, then retry the tracker. Only matters if ranges
  inside compressed ELF sections are read; one chunk per section (0.3-3 MB) costs ~0.
  The spike's numbers are in spike/courgette/REPORT.md.
- Option, parked: whole-file scanners (cpio-scan; `zlibseq`'s, if built) skip files that are one
  media file from start to end: `internal/terminal`'s `Whole(r, size)`, called beside cpio-scan's
  `random(head)`, which passes most media (of a Mac's files over 64 KiB, 2,414 of 2,458 PNGs and
  all 1,124 .jpg were still read whole). It must prove the format reaches the end, or an archive
  appended to a PNG is missed: RIFF by its length, MP4 by its boxes, PNG by its chunks to `IEND`.
  Not JSON or JPEG, whose proof reads the whole file. A skip is an ordinary tried key, no flag on
  the object: a PNG's IDAT is zlib, which an analyzer may yet open. Head sniffs, pack, aliases and
  verify do not skip. It saves one read a file per scanner version, less for packed files, which
  are built to be read. First count the store's undecomposed bytes over 64 KiB by format: if those
  three are a few percent, wait for a second scanner.
- Split files that `joins.go` leaves in parts:
  - Three parts or more, where releases have different middle parts of one size at one path: each
    set passes `Whole`, which reads only the header (zip: the ends), so all are left as ambiguous.
    Of the 13 split ZIPVFS maps seen, one has three parts. First see whether a rescan logs it
    ("sets of parts would make a file of it"). If so, let the format choose: ZIPVFS's page map
    must agree with the slot headers in the middle part, zip's directory with its local headers.
    Join only if exactly one set passes. For a split zip (`.z01`) `CheckParts`' proof tells
    already, but reads each set whole, so it is run only on a set nothing else rivals.
  - Split gzip: nothing in it says its length, so proof is inflating to the CRC and size at the
    end, a full read per set tried. Bound the sets first.
    Count them in the archive first.
  - Sparse image parts that no container holds (`overlays.go`): nothing in them tells that the last is
    missing. Parts under one directory of refs could be a set, if that is found some other way.
- EROFS images made with `-Eztailpacking`, `-Efragments` or `-Ededupe`, or by LZMA, DEFLATE or zstd,
  are refused (`analyze/erofs`). The first three need only the reader to know them; the others an op
  each. So are those whose blocks start their clusters (`-Elegacy-compress` of mkfs.erofs 1.8): how
  long such a block is has to come from decoding it.
- Gzips of more than 4,096 members (`maxMembers`; bgzip makes one for each 64 KiB) are not joined.
  Each range read of the joined file decodes its recipe's whole JSON (`splice.parse`) and encodes the
  recipe for its ID (`rangeEnvOf`), so reading every member is quadratic. Keep the parsed layout in
  the archive's cache (`CacheOf`, as `inflate` keeps its index) and the ID with the plan, then raise
  the bound. Reads of any large tar or image a range at a time gain too.
- `hdiffpatch@1` reads a base that is built through `growingReader`: a cgo callback and a `pread` a
  read, about 20% of CPU verifying chunked deltas, and a temporary file a window. Read a
  window-sized one into memory, as a stored base is; it must then be whole before patching
  starts, and `HoldsBase` and `DecodeMemory` must count it.
- A whole chunk a window wants goes through `nodeInput.Open`, which joins a build running or kept,
  but starts one that is not shared, so a neighbouring window may build it again. Not measured.
- A pack with nothing new still took 26 s on the store: 23,176 blobs skipped at ~1 ms
  each (paths, tried keys, signatures looked up one at a time). Batch the lookups.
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
- `cpio-scan` leaves an archive after other bytes in a file that starts with one: `cpio` takes
  the file and keeps the rest as its own bytes.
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
  and the alias workers read the spool. Deflate's plain text need not be: its compressed
  parent is usually in place, so checkpoints from a first inflate (zran's, as go-rapidgzip
  keeps for `inflate@1`) would serve the non-streaming analyzers' reads (ext4, bootimg,
  SQLite) by inflating from the nearest one, decoding twice instead of writing and reading
  the plain text; a piped parent would spool its compressed bytes instead. AES plaintext is
  already read at offsets. Count how often a deflated child meets a non-streaming analyzer
  in the full archive before building it.
- Many small streams cost much index: a 381 MB zip of 171 members, mostly zips, 45k files in
  all, gave 133k blobs and 127k recipes, a 704 MB store.db. Measured on 77 Go module zips in a
  zip (15,077 files, 43 MB; little shared): opened 96 MB (store.db 78, blobs/ 18), 124 with
  aliases; whole (`--effort store`) 41. Of the 78, 21 are the small files' own bytes; the rest is
  3.8 KB a file, 5.6 with aliases, where a file takes 2.9 zipped.
  a. Parked: an option, per ingest and not per store (releases that share files want opening),
     to leave a zip inside a zip whole, noted on the object so that a later full-effort compact
     or rescan leaves it too. The outer zip is still opened, so equal inner ones are kept once.
  b. For every store: `analyzed` repeats the ~260-byte list of analyzers tried an object (4.6 MB:
     intern the lists); `paths` holds each key three times (10.4 MB: `paths_key` nearly repeats
     the unique index); `aliases` and `aliases_id` each hold every digest and 32-byte hash (28 MB
     for 15 kinds: integer object ids would shrink these and `recipe_inputs`, a large migration).
- That ingest peaked at 14 GB of memory on 16 cores. Not looked into.
- Tune the cascade's constants (delta.go: `contentSimilar`, `sizeRatio`, `deltaWorth`)
  on the ground-truth pairs as that set grows. `contentSimilar` 0.02 only turns away a
  base found by content with exactly two minima in common in one band (2/128): one band
  key shared means at least that.
- Edits denser than 32 bytes spoil both signatures; same-path bases are not gated, so only
  bases found by content are missed that way.
- Format-aware differs: a registry holds one differ, and pack records every delta under its
  `Op()` (delta.go). Several, each taking pairs by the target's hint (path, kind) and head
  as analyzers `Sniff`, tried in order with hdiffpatch last, would let a differ for a format
  that cannot be decomposed (executables, Courgette-style; see docs/plan.md) take its pairs.
  Pack's blob objects carry no hint yet (`Hint{}` in delta.go's pack loop): fill it from the
  recorded paths. Worth it once a format shows a gain.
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
- sqliteblob skeletons (UFI_MD: 120 MB, ~25 MB zstd) delta to ~70% of themselves between
  releases, so pack keeps them whole (UpdateDate, record headers, size prefixes and the PK
  index change). The UFI databases rebuild byte-exact from their rows instead (spike:
  `spike/sqlreplay`): page_size 4096,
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
