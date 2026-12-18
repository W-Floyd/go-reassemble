# Single-pass ingest of stream containers

Status: built (59439ac's design, with prediction by head hash, section 3): at any depth, for
tar, cpio and zip; a child read from a pipe (a decompressor's output) is streamed as it is
spooled (section 7). A zip's entries (name, mode, kind) are in the central directory, after the
members: its streamer fills in the entries it reported once it has read the directory, which
ingest reads when Stream returns.
Measured with `_scratch/readamp`: a new tar, the same tar again, and a tar with one member
changed are each read once; a change past a member's first 64 KiB costs one re-read of it.
The pass takes the store's identity hash alone (BLAKE3 by default): aliases are taken by the
alias step, during ingest on cores it leaves idle (section 6). The container's hash runs on a goroutine of its own beside each member's,
so a stored tar re-ingests at about one core's rate of the hash (2 GB/s on an M4 with
BLAKE3, against 0.4 to 0.8 GB/s when the pass took SHA-256, SHA-1 and MD5).

## Problem

Ingest names every object by reading it, then analyzes it with random access, then verifies
the analyzer's recipe by rebuilding it. For a container read from a slow source those are
separate passes over the same bytes. Measured with a counting reader around the source
(`_scratch/readamp`, after e7267f3):

| ingest of | source bytes read |
|---|---|
| a tar already stored | 1.00x its size |
| a new tar of leaf files | 3.15x |
| a tar with one member changed | 4.53x |

The changed tar, which is what every new release of a package is:

| reads | for |
|---|---|
| 1.00x | naming the tar (all three digests: depth 0) |
| 1.00x | naming each member in place (SHA-256) |
| 1.00x | verifying the tar's splice by rebuilding it: stored members are held in place, so the rebuild reads the source |
| 0.77x + 0.77x | the changed member: delta search, then its other digests (deltas at ingest are opt-in now; `pack` makes them) |

On the trial server the source is a full spinning-disk pool that streams about 280 MB/s, and
the page cache does not keep repeats of multi-GB files. Ingest of the 2022 trial releases ran
at ~29 MB/s before e7267f3 (six reads).

## Goal

One sequential read of a container from its source, for tar and cpio, and for zip
where its local headers allow: the container named, each member named, new members copied
once, the container's recipe proven, all from that pass. Unchanged members cost no writes.

## Design

### 1. The pass

Ingest reads the head, and if the analyzer it would choose (the highest-priority
one whose Sniff accepts) also implements `Streamer`, it reads the object once, start to end,
and tees the bytes to:

- the object's digester (its identity hash);
- the streamer, which parses the format as it goes by and reports spans;
- for each member span, a member digester (identity hash), and the member's bytes to scratch space
  unless the member is predicted to be stored already (section 3).

Everything else is the current random-access path, unchanged: other analyzers, a pass's own
members (named already, they are analyzed from their scratch copies), and any streamer that
fails (it falls back, re-reading).

### 2. Streamer

An optional interface beside `Analyzer`:

```go
// Streamer is an Analyzer that can also take its object as a stream, read once, and report
// how it is laid out. Spans cover the object in order, without gaps or overlaps.
type Streamer interface {
	Stream(ctx context.Context, r io.Reader, size int64, span func(Span) error) error
}

type Span struct {
	Off, Len int64
	Member   *Entry // nil: the container's own bytes (headers, padding, directory)
}
```

The streamer only parses. The archive assembles the splice from the spans: the residue of
the container's own bytes, `Zeros` runs, member inputs, and their entries. So the streamer
cannot get a recipe wrong, only the layout. And the layout is what the proof in section 4
checks.

- **tar:** ustar/GNU/PAX headers inline; regular files are members, as now. GNU sparse
  members stay container bytes, as now.
- **cpio:** newc/odc headers inline.
- **zip:** local headers inline. A member whose sizes are only in a data descriptor
  (flag bit 3) ends where a descriptor with its signature and that length begins: the
  streamer reads ahead to find it, up to 64 MiB, and fails past that. Everything after the
  last local header is container bytes, read whole; archive/zip then reads the central
  directory from the bytes kept (headers, descriptors, that tail, and the last 65 KiB, where
  it looks for the directory's end), as Analyze does, failing where it would read member
  data. Its members must be exactly those streamed, names, sizes and CRCs agreeing with the
  local headers, or the streamer fails.

### 3. Members: copy or not

Whether a member is stored is known only after its last byte is hashed. Copying every member
to scratch space during the pass makes the source a single read, at the cost of writing (and
then dropping) the members already stored: most of a new release.

So the store keeps a head index: every object that enters it records (identity hash of its
first 64 KiB, or of all of it if shorter; size) → its identity hash, whichever way it enters (ingest,
decomposition, a delta, adoption from scratch). Once a member's head has passed:

- **no match:** certainly new. It is copied to scratch from its start (the head is buffered
  until then), and after the pass adopted, or analyzed further from the copy (a gzip, an ext4
  image) by the current path, concurrently as now. The copy is written as the store keeps
  blobs (`Store.CreateBlobTemp`): in fsstore, seekable zstd frames, compressed off the pass
  goroutine and written in order, so adopting it is a rename (section 5).
- **a match:** probably stored. It is hashed, not copied, and referenced by hash if it is
  stored. If not (same head and size, another body), it is re-read once.

Unlike prediction by path, this needs no predecessor: a renamed or moved file, or one another
model shares, is recognized too. A wrong guess costs one re-read, never a wrong result. A
release costs one read and writes only what is new.

### 4. Proving the splice without rebuilding it

The archive built the splice from spans it hashed itself. The splice equals the container
when:

- the segments, in order, cover `[0, size)` with no gap or overlap;
- each member segment places input i's bytes `[0, Len)` at the span's `Off`, and input i is
  the member hashed from exactly that span;
- the residue segments copy bytes recorded from the container's own spans, at their offsets;
- the container's identity hash came from the same pass.

That is a check over the recipe and the recorded spans, with no I/O: a proof of what the
rebuild shows, from the same bytes. "Every recipe is verified before it is stored" still holds;
for these recipes the verification is the proof. Everything else (deflate, deltas, block
maps, nested analysis) is still rebuilt. `WithRebuildAll` keeps rebuilding these too, for
tests and for paranoia.

### 5. Concurrency and memory

The pass is sequential, one container at a time. What follows it per new member (adopting,
nested analysis from scratch) runs on the existing slots (`WithConcurrency`).

New members are compressed during the pass, on cores it leaves idle: a raw scratch copy was
read back and written again compressed after it, so on the trial server the pass wrote every
new byte raw at ~950 MB/s and then compressed and wrote it again on 25 to 34 cores. A blob
temp compresses its first 16 frames (the frames `worthCompressing` would compress whole) and
judges from them: if they save 5%, the rest is compressed too; if not, the rest is written raw
and not compressed. A blob of up to 16 frames is judged as before; past that, a guess wrong for
the whole falls back to what a plain temp file gets (compressed after all, or unpacked), at
the cost of the second pass. Reads of a compressed temp, by analysis of a member that turns
out to be a container, go through a frame cache shared by every seekable reader open (twice
GOMAXPROCS frames), so members hashed concurrently from one copy decode each frame about once.

Measured with `_scratch/ingestbench` on an M4 (16 cores, files in the page cache):

| ingest of | before: wall, CPU, written | after |
|---|---|---|
| a tar of 8 new 256 MiB map-like members (half noise, half pattern in 4 KiB blocks) | 2.0 s, 5.6 s, 3093 MiB | 1.1 s, 4.2 s, 1045 MiB (the blobs) |
| a tar of 4 new tars of 4 such 64 MiB files, decomposed | 1.7 s, 7.2 s, 2571 MiB | 1.0 s, 5.6 s, 1045 MiB |
| a tar of 96 gzip members, 118 MiB (preflate-bound) | 5.1 s, 61 s, 664 MiB | 5.2 s, 62 s, 259 MiB |

A member decomposed rather than stored was compressed for nothing: 1.0 to 1.4 CPU-seconds
per GiB of map-like data to compress it and decode it again, against 0.3 for writing and
reading it raw, and its in-place members are decoded twice (hashed, then copied when adopted).
It still writes half the bytes, and its members are written once instead of twice, so the
nested tar above is faster overall. Incompressible members (a gzip) cost 16 frames' compression. Memory is digest state, the container's own bytes (headers: small),
and one span record per member. A million-member tar is about 100 MB of records.

### 6. Aliases during ingest

`WithIngestAliases` (off by default; the CLI's `--aliases`) starts a pool of alias
workers (`WithConcurrency` of them) with each ingest. Each object is queued as soon as it is
stored (a leaf once adopted, a container once its recipe is stored) and read back by the alias
step's code (`aliasOne`: one read, every hash on its own goroutine, rows only if the identity
hash of the bytes read matches), while it is likely still in the page cache. A decomposed
object is read from its scratch copy, or from the copy it was read in place from, which is
pinned until then (2 GiB at most; past that, and with no copy, it is built: a deflate stream
by preflate). The top object, read in place, is read from the start, behind the pass, unless
its head and size are stored; its rows are recorded only if it is the object ingest names.
Rows join the ingest's batch. Ingest waits for the queue before it returns, with every core
the workers' by then; what they could not take is left for `aliases`.

They run only on cores ingest leaves idle. Goroutines have no priorities, and ingest's work is
not all on its slots (the pass, compression, preflate's threads), so an `idleGate` watches the
process's CPU time (getrusage) every 20 ms: ingest's share is that less the core-time the
workers held. They may use the cores ingest left idle at its busiest over the last 240 ms, less
GOMAXPROCS/8, halving that when the process saturates; each takes cores 4 MiB of hashing at a
time, and a large object's hashes share as many goroutines as it was granted. Slots alone
were not enough: on an M4 two spinning goroutines beside a preflate-bound ingest that averaged
12 of 16 cores slowed it 10 to 20%, and a gate admitting on average idleness slowed it ~10%.

Measured with `_scratch/ingestbench`, GODEBUG=cpu.sha2=off (SHA-256 as slow as the server's),
on an M4; "after" is the old order, AliasesFrom once ingest returns:

| ingest of | ingest alone | aliases after | with workers: ingest's own work, then the rest |
|---|---|---|---|
| 8 new 256 MiB map-like members, source read at 450 MB/s | 4.8 s | +7.2 s | 4.8 s, +2.6 to 3.3 s |
| 96 gzip members (preflate-bound, ~12 of 16 cores) | 4.4 to 5.1 s | +3.6 to 4.1 s (50 CPU-s: preflate rebuilds) | 5.0 to 5.3 s, +0.8 to 1.0 s (13 CPU-s) |

The I/O-bound tail is the top tar's SHA-256 (2 GiB at ~300 MB/s), which cannot go faster
than one core; the members are done during the pass. The CPU-bound ingest took ~20 of 386
objects during its own work, the rest once it was done, in a third of the old time: read from
pinned copies instead of rebuilt.

### 7. Nested containers, and children of unknown size

A child below depth 0 is streamed as the top object is: read in place if it is a section of
its parent, and otherwise (a pipe: deflate's plain text) copied to scratch space as the pass
reads it, so a tar inside a 16 GB gzip is split, hashed and stored while it is inflated,
instead of after it is spooled whole and read again.

- A pipe's size is known only at its end. The streamer is picked by Sniff given a lower bound
  (the head and one byte more), and Stream gets size -1: it reads to the end of r for its last
  span, and the pass checks the spans against the bytes read. Once the size is known, the pick
  is checked against Sniff with it; a different pick falls back to the random-access path.
- Nothing reads the spool until the pass ends (fsstore seals a scratch file on its first
  read). Members whose bytes were not copied (a head that matched, more than 1,024 held, or a
  zip's, whose entries come at the end) are ingested after the pass, re-read from the
  completed spool.
- A new member whose span is `Final` (tar, cpio) is ingested from its copy as soon as it is
  read, alongside the rest of the pass, rather than once the container is named. The
  container's own Exists and Tried checks still come at the end: for a container stored
  already, the speculative work is a hash of each member and a lookup, its members found
  stored as they pass. A container that turns out to be stored, an ancestor of itself, Tried,
  or another analyzer's, leaves the members stored meanwhile for GC, as a proposal that fails
  verification does.
- The spool is the fallback's source, the blob if nothing decomposes the child, and what
  alias workers read later (`lasting`). It costs a write of the child even when the child is
  then stored by a recipe, as spooling did before.

## What changes

- `op.go`: `Streamer`, `Span`.
- `ingest.go`: the streaming branch (`stream.go`); prediction; member adoption from scratch;
  the splice assembly and its proof. `analyze/tar`, `analyze/cpio`, `analyze/zip`: `Stream`.
- `ops/splice`: a builder that takes spans, or the archive's own assembly using
  `splice.Builder`.
- Nothing in the recipe format, the store, or the frozen ops. A streamed tar's recipe is
  byte-identical to the random-access one, which tests check: every `TestIngestRebuild` row
  ingested both ways must store the same recipes and blobs.

## Expected

| ingest of | now | streamed |
|---|---|---|
| a tar already stored | 1.00x | 1.00x |
| a new tar | 3.15x | 1.00x, plus a write of every member |
| a tar with one member changed | 4.53x | 1.00x + the changed member once more, if predicted; delta search then reads the scratch copy |

On the trial server that is about 280 MB/s, disk-bound, instead of ~60 MB/s (estimated after
e7267f3). The trial measures it: the same two releases, both before and after.

## Open questions

1. **Prediction.** Is path and size from recent same-key containers good enough? The cost
   of a wrong guess is one re-read of that member, never a wrong result.
2. **The proof in place of the rebuild,** for streamed splices only. It changes the README's
   "every recipe is built" to "built, or proven from the bytes it was made from".
3. **Scope.** Depth 0 only, tar and cpio first, zip second. Nested containers inside a new
   member come from scratch space on the store's disk, where random access is cheap.
