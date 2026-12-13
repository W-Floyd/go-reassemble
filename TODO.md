# TODO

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
- Children not readable at offsets are still spooled before hashing, stored or not: ext4's
  metadata (built by a scan) and zipcrypto's plaintext (a stream cipher).
- fsstore leaves a large blob's file behind when its adoption never commits, or a busy
  checkpoint defers removing a deleted one: rowless garbage until the same content returns.
  Sweep it, ruling out another process's uncommitted adoption first.
- Delta search holds the base it encodes against whole: klauspost takes a dictionary only
  as bytes. Screening streams the rest, when their signatures are not stored yet.
- Window MinHash misses edits denser than its 64-byte window: 1 byte edited every 64 scores
  0.01 yet deltas to 0.03 of the target alone, and is screened out. Only such regular
  strides do it (every 128 scores 0.34).
- Signatures are computed by `pack`. The alias step (aliases.go) reads every new object
  once, off the read pass: sign them there (`minhash.Hasher` takes the bytes as they stream).
- Ingest's deltas (`-deltas`) still look only at the same path; the band index could
  supply candidates there too.
- klauspost's best level with a raw dictionary misses most matches in large pairs: a 128 MiB
  text file with one edit made a 3.9 MB delta against its predecessor, `zstd -19 --long=28
  --patch-from` 60 KB; a 128 MiB random file with one edit made none worth storing. Encode
  large pairs with the zstd CLI (same frame format, zstd-patch@1 decodes it).
- Delta memory counts only zstd-patch chains in building a base (`buildMemory`); a base
  built through other ops is assumed to stream.
- Pack records a blob searched in vain under a key of its bases, one more key each time they
  change; nothing prunes the old keys short of gc forgetting the object.
- Low priority, no ext2/3 archive seen yet: go-ext4 refuses images without extents (ext2/3) in `NewSuperblockWithReader`, though it
  can read block-mapped files. Relax that gate so `analyze/ext4` covers them; add rows to
  `TestIngestRebuild` (`-t ext2`, `-O ^extent,^64bit`).
- go-ext4's `BlockRuns` looks up each block separately: 0.5 s of a 3 GB image's 32 s
  ingest. Walking extents would make it proportional to extents.
- A delta of 1 MiB or more still builds a best-level encoder for its base (klauspost takes a
  dictionary only at construction): 68 MB of tables an attempt. A dictionary-reset API, or
  encoding through the zstd CLI for large inputs, would avoid it.
- Navigation map members (200–620 MB, most of a vendor package) are over `maxDeltaInput`
  and stored whole each release. Measure `zstd --patch-from --long` on a pair from
  consecutive releases before raising it.
- `analyze/ext4` accepts a PNG now and then on the 2-byte superblock magic alone; check
  more superblock fields before trying it.
- `analyze/zipcrypto`'s password search is confirmed on synthetic and Info-ZIP archives and
  on a real vendor `update.bin` (three traditional-cipher members, none opened by
  the wordlist on hand). Still untested: a member a `-secrets` password actually opens, and
  `-search` against a real member whose password is short enough to recover.
