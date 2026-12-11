# TODO

- Pack small blobs and the digest index: one file per object costs a 4 KiB block each on
  APFS (1.2 MB of index entries took 7.7 MB on disk for two Go module tars and a cpio). See
  `store/fsstore`.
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
  in `state/analyzed.db`, including "left opaque".
- `fsstore.BlobSize` opens a compressed blob to read its seek table on every call; the
  planner calls it per node. Cache sizes.
