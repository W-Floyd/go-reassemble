# Single-pass ingest of stream containers (proposal)

Status: approved 2026-12-12, being built: depth 0, tar and cpio first, zip second.

## Problem

Ingest names every object by reading it, then analyzes it with random access, then verifies
the analyzer's recipe by rebuilding it. For a container read from a slow source those are
separate passes over the same bytes. Measured with a counting reader around the source
(`scratch/readamp`, after e7267f3):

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
| 0.77x + 0.77x | the changed member: delta search, then its other digests |

On the trial server the source is a full spinning-disk pool that streams about 280 MB/s, and
the page cache does not keep repeats of multi-GB files. Ingest of the 2022 releases ran
at ~29 MB/s before e7267f3 (six reads).

## Goal

One sequential read of a container from its source, for tar and cpio, and for zip
where its local headers allow: the container named, each member named, new members copied
once, the container's recipe proven, all from that pass. Unchanged members cost no writes.

## Design

### 1. The pass

At depth 0, ingest reads the head, and if the analyzer it would choose (the highest-priority
one whose Sniff accepts) also implements `Streamer`, it reads the object once, start to end,
and tees the bytes to:

- the object's digester (all three digests, as now at depth 0);
- the streamer, which parses the format as it goes by and reports spans;
- for each member span, a member digester (SHA-256), and the member's bytes to scratch space
  unless the member is predicted to be stored already (section 3).

Everything else is the current random-access path, unchanged: other analyzers, objects
below depth 0, and any streamer that fails (it falls back, re-reading).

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
  (flag bit 3) cannot be delimited while streaming without inflating, so the streamer fails
  and ingest falls back.

### 3. Members: copy or not

Whether a member is stored is known only after its last byte is hashed. Copying every member
to scratch space during the pass makes the source a single read, at the cost of writing (and
then dropping) the members already stored: most of a new release.

So the pass first predicts. Before it starts, it gathers the members of recent containers
under the same path key (`navi_backup.tar1` to `tar9` share `navi_backup.tar#`) from their
splice recipes' entries: exact member path to (SHA-256, size). A member whose path and size
match one is predicted stored, and is hashed but not copied. After the pass:

- **predicted, and its hash matches:** referenced by hash; no write, no further read.
- **predicted, but it changed:** re-read from the source, once (the only second read).
- **not predicted:** already copied to scratch. It is dropped if its hash turns out stored.
  Otherwise it is adopted, or analyzed further from the scratch copy (a gzip, an ext4 image)
  by the current path, concurrently as now.

A release whose members mostly keep their paths and sizes costs one read and writes only
what is new. The first release of a model costs one read and a write of everything, as now.

### 4. Proving the splice without rebuilding it

The archive built the splice from spans it hashed itself. The splice equals the container
when:

- the segments, in order, cover `[0, size)` with no gap or overlap;
- each member segment places input i's bytes `[0, Len)` at the span's `Off`, and input i is
  the member hashed from exactly that span;
- the residue segments copy bytes recorded from the container's own spans, at their offsets;
- the container's SHA-256 came from the same pass.

That is a check over the recipe and the recorded spans, with no I/O: a proof of what the
rebuild shows, from the same bytes. "Every recipe is verified before it is stored" still holds;
for these recipes the verification is the proof. Everything else (deflate, deltas, block
maps, nested analysis) is still rebuilt. `WithRebuildAll` keeps rebuilding these too, for
tests and for paranoia.

### 5. Concurrency and memory

The pass is sequential, one container at a time. What follows it per new member (adopting,
compressing at rest, nested analysis from scratch) runs on the existing slots
(`WithConcurrency`). Memory is digest state, the container's own bytes (headers: small),
and one span record per member. A million-member tar is about 100 MB of records.

## What changes

- `op.go`: `Streamer`, `Span`.
- `ingest.go`: the streaming branch at depth 0; prediction; member adoption from scratch;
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
