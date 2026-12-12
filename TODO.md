# TODO

- Writes from another goroutine during `fsstore.Batch` join that batch, and roll back with
  it: what ingest's concurrent children rely on. Concurrent `Ingest` calls on one store
  share it too; give each its own batch.
- On Linux, `syncPaths` still fsyncs each file and directory in turn at the end of a batch.
  Measure on real hardware, and sync them concurrently if it pays.
- `-j`'s memory bound is per object, not total: each concurrent deflate stream may hold up to
  `preflate.PlainLimit` in memory. Weigh slots by size, or stream preflate (below).
- `Archive.plan` falls back to the next cheapest option only before building; a build that
  fails verification mid-stream is an error. Materializing small objects would allow retry.
- `cpio` analyzer reads padding between concatenated archives 4 bytes per `ReadAt`.
- Ingest still reads a container's bytes about three times: once to name it, once per
  member to name each, and once more to verify its splice by rebuilding it (from the source,
  for members already stored). A stream format (tar, cpio, zip's local headers) could name
  the members in the container's own pass, and a splice whose inputs are slices of the
  container laid out at the offsets they were named from is proven by that bookkeeping,
  without a rebuild. Measured: an already-stored container 1.0x, a new one 3.15x, a release
  with one member changed 4.5x its size read (scratch/readamp).
- Children not readable at offsets are still spooled before hashing, stored or not: ext4's
  metadata (built by a scan) and zipcrypto's plaintext (a stream cipher).
- `preflate@1` and the deflate analyzer hold a whole stream and its content in memory (up to
  `preflate.PlainLimit`, 1 GiB). Streaming it is written and stashed ("preflate streaming"
  in `git stash list`: a chunked FFI, framed corrections in `preflate@1`, the analyzer piping
  plain text into its child), but blocked upstream: preflate-rs's chunked analysis
  (`PreflateStreamProcessor::decompress`, then `shrink_to_dictionary`) fails with
  `MatchNotFound` at a chunk boundary on most streams, at upstream 4c1c833 as on the fork.
  Reproduce: `gzip -9` of 4 MiB of generated word-and-number text, `plain_text_limit` of
  1 MiB (fails at the third chunk), against preflate-rs's own `decompress` loop. Its
  incremental tests pass only because their samples do not trigger it.
- fsstore leaves a large blob's file behind when its adoption never commits, or a busy
  checkpoint defers removing a deleted one: rowless garbage until the same content returns.
  Sweep it, ruling out another process's uncommitted adoption first.
- `Pack` plans each candidate base with a fresh planner to rule out cycles; slow on large
  path groups. Memoize per blob.
- Delta search builds each candidate base fully in memory (up to 256 MiB each); stream it.
- Low priority, no ext2/3 archive seen yet: go-ext4 refuses images without extents (ext2/3) in `NewSuperblockWithReader`, though it
  can read block-mapped files. Relax that gate so `analyze/ext4` covers them; add rows to
  `TestIngestRebuild` (`-t ext2`, `-O ^extent,^64bit`).
- go-ext4's `BlockRuns` looks up each block separately: 0.5 s of a 3 GB image's 32 s
  ingest. Walking extents would make it proportional to extents.
- Delta search allocates a zstd encoder per attempt (`bestFastEncoder.Reset`); reuse them.
- `analyze/zipcrypto`'s password search is confirmed on synthetic and Info-ZIP archives and
  on a real vendor `update.bin` (three traditional-cipher members, none opened by
  the wordlist on hand). Still untested: a member a `-secrets` password actually opens, and
  `-search` against a real member whose password is short enough to recover.
