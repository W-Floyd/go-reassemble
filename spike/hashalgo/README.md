# Spike: an identity hash chosen per store

**Status: implemented** as decided below: `init -hash blake3|sha256` (BLAKE3 by default,
`github.com/zeebo/blake3`), recipes and the store name objects by `id`, ingest takes the
identity hash alone, and the alias step (`reassemble aliases`, the end of `ingest` unless
`-no-aliases`) takes every other kind into one `aliases` table. Measured locally (Apple M4
Max, 16 cores, `GODEBUG=cpu.sha2=off` to mimic the trial server, a page-cached 512 MiB tar
of 64 noise members, `_scratch/hashpass`):

| | before (SHA-256, SHA-1, MD5 on the pass) | BLAKE3 store | SHA-256 store |
|---|---|---|---|
| new tar | 0.33 GB/s | 1.08 GB/s | 0.36 GB/s |
| the same tar again | 0.40 GB/s | 2.03 GB/s | 0.43 GB/s |
| alias step, all 15 kinds, 66 objects (1 GiB) | (on the pass) | 0.55 GB/s | 0.55 GB/s |

With SHA instructions on: before 0.41 to 0.54 and 0.83 GB/s, BLAKE3 1.08 and 2.03 GB/s. The
alias step's wall time on one object is its slowest hash's (here the 512 MiB tar, built from
its members, at SHA-256's 0.47 GB/s without SHA instructions; MD5's 0.8 GB/s with them).

**Question.** Ingest and verify on the trial server are bound by SHA-256: one stream of it
runs at 240 MB/s there (no SHA instructions), and every byte read is hashed in order. Could a
store name its objects by a faster hash, BLAKE3, and keep SHA-256 as an alias the way it
keeps SHA-1 and MD5?

**Answer.** Yes, and it is worth it on hardware without SHA instructions: BLAKE3 is 8× SHA-256
on one core there and 34× on one stream across cores, and the disk reads at 1.6 to 1.9 GB/s,
so ingest of what is already stored would move from SHA-256's rate to near the disk's.
New data gains only if SHA-256 is taken after ingest, off the read pass.

## Measurements

`go run ./spike/hashalgo/speed` (1 GiB per figure, 1 MiB writes).

debian-hp-z440, Xeon E5-2698 v4 (40 threads, AVX2, no SHA-NI), Go 1.27.4, under a
background load of about 6:

| Hash | One stream | 20 streams, total |
|---|---|---|
| SHA-256 | 240 MB/s | 3.3 GB/s |
| SHA-1 | 622 MB/s | 7.9 GB/s |
| MD5 | 475 MB/s | 8.3 GB/s |
| BLAKE3, `github.com/zeebo/blake3` (one core a stream) | 1.9 GB/s | 27.6 GB/s |
| BLAKE3, `lukechampine.com/blake3` (a stream's tree across cores) | 8.2 GB/s | 35.2 GB/s |

`openssl speed -evp sha256` agrees: 274 MB/s in 16 KiB blocks. The staged packages read at
1.6 to 1.9 GB/s with `dd iflag=direct`.

Apple M4 Max (SHA instructions), for contrast: SHA-256 2.9 GB/s a stream, BLAKE3 2.2 GB/s
on one core and 14 GB/s across cores. Where the CPU has SHA instructions, SHA-256 is not the
bottleneck and BLAKE3 buys little on one core.

On the trial, a tar already stored ingests at about 195 MB/s (one SHA-256 of the container,
its members' alongside): that is the floor today for anything read in one pass.

## Design

**One identity hash per store, chosen at `init`, never changed.** Content addressing needs
one function per store: two names for the same bytes would split deduplication. `Hash` stays
`[32]byte` (BLAKE3-256 and SHA-256 are both 32 bytes); the store records which function made
its names, and `init` picks one (`-hash blake3|sha256`, or by measuring: SHA-256 where the CPU
has SHA instructions, BLAKE3 elsewhere). A store is read anywhere: the choice affects speed,
not portability.

**SHA-256 becomes an alias.** In a BLAKE3 store it joins SHA-1 and MD5 in the alias tables
and in each recipe's target (`{"id", "size", "sha256", "sha1", "md5"}`), and `sha256:` lookups
work as `md5:` ones do. In a SHA-256 store nothing changes but the field names.

**When SHA-256 is taken decides what new data gains:**

- *Inline*, as SHA-1 and MD5 are now, beside the identity hash for each new object: objects
  already stored are hashed by BLAKE3 alone, near the disk's rate; new data is still read at
  SHA-256's single-stream rate, since the pass waits for it.
- *Deferred*: ingest takes the identity hash alone, and a later step (end of ingest, or
  `reassemble aliases`) takes SHA-256, SHA-1 and MD5 of objects that lack them, many objects
  at once (3.3 GB/s total for SHA-256 across 20 streams here, against 240 MB/s for one).
  Ingest runs near the disk's rate throughout; an object's aliases are missing until the
  step has run, and lookups by them fail until then. A top-level file the caller wants named
  by SHA-256 at once can be hashed inline on request.

Deferred makes the most of this hardware; inline is the smaller change. Both keep every
alias for every object eventually.

**Verify and get** check the identity hash: in a BLAKE3 store the 43% of verify that was
SHA-256 on the trial (before SHA-1 and MD5 were made optional) becomes a few percent.

## What changes

- `Hash` uses: 412 lines in 30 non-test files, mostly unchanged in type; `Digests.SHA256`
  (184 uses) splits into the identity hash and a SHA-256 alias.
- `Digester`: identity hash first, aliases after (now SHA-256 first, SHA-1, MD5); the head
  index (`heads`) is keyed by the identity hash of the first 64 KiB.
- Recipe JSON: `target.sha256` and inputs' `sha256` become `id`; `target.sha256` stays as an
  alias. Pre-release, so in place: fixtures, ops.lock and historical stores regenerated.
- fsstore schema: columns named `sha256` become `id`; a `sha256` alias table beside `md5` and
  `sha1`; the store's hash recorded in its metadata. memstore likewise.
- CLI: `init -hash`; output names objects by the identity hash, with `sha256:` accepted for
  lookup.
- Dependency: `lukechampine.com/blake3` (pure Go with assembly, no cgo), or `zeebo/blake3`
  for one core a stream (ingest already hashes many objects at once, so one core each may be
  enough; measure both in the pass).

## Expected effect on the trial (one release, 45 GB, 9.4 min ingest)

About 29 GB of it is already stored and now read at about 195 MB/s: about 150 s that BLAKE3
would bring near 20 s. The 16 GB of new data takes at least 66 s at SHA-256's rate inline,
and leaves the read pass if deferred. Verify's hashing drops to a few percent.

## Decided

- Every hash but the identity hash is taken by an alias step, never on the read pass:
  SHA-256 (in a BLAKE3 store), SHA-1, MD5, and any added later. Ingest takes the identity
  hash alone; the step fills in what objects lack, many at once.
- New stores default to BLAKE3; `init -hash sha256` remains for hardware where SHA-256 is as
  fast.
- CRC-32 (IEEE, as zip, gzip and PNG record it) joins the aliases, so a zip member can be
  found by its header's CRC without inflating it. At 32 bits it collides: `crc32:` lookups
  take the size too, as the headers carry both, and may still return several objects.
- The alias kinds, all taken by the alias step from one read of each object:
  - published by other systems: SHA-256 (in a BLAKE3 store), SHA-1, MD5, SHA-512, git blob
    ids (SHA-1 and SHA-256 of `blob <size>\0` and the bytes), S3 multipart ETags for 8 and
    16 MiB parts, Dropbox's content hash (SHA-256 of 4 MiB blocks' SHA-256s);
  - recorded by formats beside compressed data, so that data is found without decompressing
    it: CRC-32 (zip, gzip, 7z, PNG), Adler-32 (zlib), XXH64 (zstd frames), XXH32 (LZ4
    frames), CRC-64/ECMA (xz), CRC-32/BZIP2 (bzip2).

  About 20 CPU-seconds a GB on the trial server, a few seconds a GB of wall time on one
  object (its slowest hash, each on its own goroutine) and objects taken side by side; about
  14 rows an object, roughly 1.5 GB of index a million objects. The set is a store setting,
  all by default: a kind dropped is not taken, a kind added is filled in by the next alias
  run. Similarity hashes (TLSH, ssdeep) are not aliases: they need a nearest-match index of
  their own, and would pick delta bases better than paths do.
- Aliases are computed from the bytes, never copied from a header. A value a container
  declares (a zip's CRC and sizes, which may be zero, disagree between its headers, or be
  false) is only ever a lookup key: a wrong one misses, it cannot match the wrong object,
  and a 32-bit match is a candidate, confirmed by the identity hash of what was read before
  anything relies on it.

## Settled since

- The alias step runs at the end of each CLI ingest, on what it reached, reading the file
  just ingested instead of building it; `ingest -no-aliases` skips it, and `aliases` runs
  it over the whole store.
- `zeebo` over `lukechampine`, in the real pass (`_scratch/hashpass`, an ingest of 16 inner
  tars of 16 members each, children ingested concurrently): with all 16 cores, lukechampine
  was faster (1.3 against 1.0 GB/s new, 8 against 2 GB/s again, page-cached); held to 4
  cores, it lost (0.45 to 0.54 against 0.73 GB/s new, and erratic re-ingest), spreading
  each stream across cores the others were using. One core a stream already reaches the
  trial server's disk (1.9 GB/s against 1.6 to 1.9), which runs under a background load.
- Recipe IDs stay SHA-256 in every store: they name recipes, not bytes, and hash a few
  hundred bytes each.
