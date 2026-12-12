# TODO

- Writes from another goroutine during `fsstore.Batch` join that batch, and roll back with
  it. Fine for the CLI; give concurrent library callers their own batch.
- Ingest leaves children of a rejected proposal stored and unreferenced; GC (phase 5) must
  collect them.
- `Archive.plan` falls back to the next cheapest option only before building; a build that
  fails verification mid-stream is an error. Materializing small objects would allow retry.
- `tar` analyzer reads through entry data to skip it (archive/tar cannot seek through the
  counting reader). Wrap a seeker that also counts.
- `cpio` analyzer reads padding between concatenated archives 4 bytes per `ReadAt`.
- Ingest copies every child to a temporary file to hash it, even when it is already stored.
  Hash the section first and copy only when it is new.
- `preflate@1` and the deflate analyzer hold a whole stream and its content in memory (up to
  `preflate.PlainLimit`, 1 GiB). Stream through preflate-rs's chunked API.
- `Rescan` retries every blob each run; record analyzer@N results per (object, hint kind)
  in an `analyzed` table, including "left opaque".
- `fsstore.BlobSize` opens a large compressed blob to read its seek table on every call;
  the planner calls it per node. Keep large blobs' sizes in `store.db`.
- `Pack` plans each candidate base with a fresh planner to rule out cycles; slow on large
  path groups. Memoize per blob.
- Delta search builds each candidate base fully in memory (up to 256 MiB each); stream it.
- go-ext4 refuses images without flex_bg or extents (ext2/3, and ext4 made without
  them) in `NewSuperblockWithReader`, though it can read block-mapped files. Relax the
  gates so `analyze/ext4` covers them; add rows to `TestIngestRebuild` (`-t ext2`,
  `-O ^extent,^64bit`).
- go-ext4's `BlockRuns` looks up each block separately: 0.5 s of a 3 GB image's 32 s
  ingest. Walking extents would make it proportional to extents.
- Delta search allocates a zstd encoder per attempt (`bestFastEncoder.Reset`); reuse them.
- vendor packages also hold zip members under traditional zip encryption, whose passwords
  go-unbrick derives; `analyze/zip` leaves them whole.
- The AES analyzer tries every high-entropy blob against every key and framing on each
  ingest and rescan; record what was tried, with the keyring's version, in `analyzed`.
