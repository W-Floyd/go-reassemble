# Plan: library, CLI and recipe format

## Goal

Ingest arbitrary files, decompose each down to the content it holds (decrypt,
decompress, unpack, recursively), store every distinct piece once by its hash, and rebuild
any ingested object byte-exact on demand, cheaply. When a new format is learned, objects
already stored whole are decomposed after the fact.

The library knows nothing about any one kind of content: everything format-specific is an
op or analyzer in the registry, and the built-in ones have no privileges a consumer's lack.
Large update archives are the first use and set the priorities below, not the design.

## Core model

Two kinds of entry share one address space, the store's identity hash of the bytes (BLAKE3
by default, or SHA-256, chosen at `init` and never changed):

- **Blob**: the bytes themselves.
- **Recipe**: how to build those bytes from other objects with one *op*.

Every object's other digests (SHA-256 in a BLAKE3 store, SHA-1, MD5, CRC-32, ...) are
recorded too, as lookup keys only (see [Other digests](#other-digests)).

An object is any hash that has a blob, at least one recipe, or both. Objects that exist
only as recipes (a deflate stream inside a zip, the zero-filled base of an ext4 image) are
*virtual*: addressable and deduplicated like any other, but never stored as bytes.

Each recipe applies one op to its inputs, and each input is another hash, so a package is
a graph of recipes that bottoms out in blobs. One op per recipe, rather than a nested tree in
one document, is what lets a tar inside two different zips, or a deflate stream inside two
gzips, be stored and described once.

A hash may have several recipes, plus a blob. Rebuilding picks the cheapest resolvable one
(see [Resolution](#resolution)).

**Recipes run both ways.** Analyzing a zip records how to *pack* it (the zip from its
members' deflate streams, each stream from its file plus preflate corrections) and how to
*unpack* it (each stream as a byte range of the zip, each file as that stream inflated). So
the graph has cycles, and which of its objects hold bytes is a separate decision. Neither
the most decomposed form nor the original is always right:

- Unpacking is usually far cheaper than repacking. Inflate runs at hundreds of MB/s;
  rebuilding the exact deflate stream with preflate ran at about 22 MB/s in the spike. A
  zip stored whole is read with no build at all, and its files can still be extracted
  from it when something needs them.
- The unpacked form earns its place when it is *useful*: its contents are shared with
  other containers that packed them differently, or are a good delta base for a file in
  another release. Or when it is *expensive to unpack*: xz and LZMA decode slowly, an
  encrypted layer needs a key, and a file nested five layers deep takes five decodes.

[Choosing what to store](#choosing-what-to-store) decides which objects are stored as
bytes. Analysis records every recipe it can verify, in both directions, either way.

### Ops and analyzers are separate

The user's "packer/unpacker" splits into two interfaces with very different compatibility
rules:

| | **Op** (packer) | **Analyzer** (unpacker) |
| --- | --- | --- |
| Does | builds bytes from inputs + params, deterministically | inspects bytes, proposes a recipe and emits its children |
| Named | `name@N`, written into every recipe it builds | `name@N`, recorded only as provenance |
| Compatibility | **frozen forever**: a recipe written in 2027 must build in 2040 | free to change: its output is verified before it is stored |
| Missing at rebuild | that object cannot be built: hard error | nothing breaks |

Every proposed recipe is built and its hash checked against the original *before* it is
stored. An analyzer bug therefore costs at most a missed decomposition, never a corrupt
archive, and the eternal-compatibility burden sits only on ops. That is deliberate: it
keeps the frozen surface small. Old analyzer versions may be deleted; old op versions may
not.

### Op versioning rules

- A version is a positive integer, not semver. Any change that could alter one output
  byte, for any params and inputs, is a new version. There is no "compatible" bump.
- A released `op@N` is never removed or changed. Refactoring its code is allowed only
  while its golden fixtures still pass (see [Compatibility](#compatibility-enforcement)).
- Ops must be deterministic: no clock, no map iteration order, no dependence on
  GOMAXPROCS, environment or host libraries. An op that compresses pins the exact encoder
  implementation inside the module (vendored source or a pinned Go module, not a system `libz`), because
  encoder output differs across library versions.
- Ops that only *decode* a stable format (zstd frames, AES) may use a library, since the
  format fixes the output. Ops that *encode* may not shell out to an external binary.
- Built-in op names have no dot (`splice`). Third-party names must contain one, in
  reverse-DNS or module form (`example.com/vendorpkg`), so they never collide with ours.
- Opening a store names any op its recipes use that the build lacks, and fails unless
  `--allow-unbuildable`: a missing op is found then, not when a read fails.
- `reassemble op-build` runs one op on input files, outside any store, and its interface
  is frozen from release. Should an op ever have to leave the build (a library breaks its
  format), a later build can run an older binary's `op-build` for that op's recipes, or
  re-analyze their objects through it, without either build reading the other's store.

## Recipe format

A recipe is one JSON document. Schema version 1:

```json
{
  "reassemble": 1,
  "target": { "id": "9f2c…", "size": 41873408 },
  "op": "splice@1",
  "params": { },
  "inputs": [
    { "id": "41aa…", "size": 1024 },
    { "data": "UEsDBBQAAAAIAA==" }
  ],
  "meta": { }
}
```

| Field | Required | Meaning |
| --- | --- | --- |
| `reassemble` | yes | Envelope schema version. Readers must support every version ever written. |
| `target.id` | yes | Lowercase hex identity hash (the store's) of the bytes this recipe builds. |
| `target.size` | yes | Byte length of the output. Used to preallocate, to estimate cost, and to fail early. |
| `op` | yes | `name@N`. Must be registered to build. |
| `params` | yes (may be `{}`) | Op-specific. Its schema belongs to `op@N` and is frozen with it. |
| `inputs` | yes (may be `[]`) | Positional; their meaning is defined by `op@N`. Each is a reference or inline data. |
| `inputs[].id`, `inputs[].size` | | A reference to another object. `size` lets the resolver check and plan without opening it. |
| `inputs[].data` | | Inline bytes, standard base64, at most 4 KiB decoded. Anything larger must be an object. |
| `meta` | no | Not used to build. Provenance and browsing aids (below). |

`meta` holds:

```json
"meta": {
  "analyzer": "zip@1",
  "tool": "reassemble v0.4.0",
  "created": "2026-12-11T15:20:12Z",
  "entries": [ { "input": 2, "path": "system/lib/libc.so", "mode": "0644" } ]
}
```

`entries` names inputs as their container named them, so the CLI can browse a package and
answer "which packages contain this file", without that information being part of the
build.

`empty` lists the container's empty files, `path` and `mode` only: no input is one. An empty
file stored deflated has an input, the deflate stream, so it is an entry, with `"empty": true`.
A recipe from an analyzer version that listed less is brought up to date by `Relist` (which
`rescan` runs first), from the recipe alone: only its `meta` changes.

**Canonical form and recipe ID.** Recipes are encoded as RFC 8785 (JCS) canonical JSON:
sorted keys, no insignificant whitespace, integers only. A recipe's ID is the SHA-256 of
the canonical encoding of the document *without* `meta`, so the same recipe found by two
analyzers or two tool versions is stored once. It is SHA-256 in every store: it names a
recipe, not bytes. Stored recipes are zstd-compressed at rest.

**Large params.** Params that grow with the content (block-map runs, tar headers) go into
an input object when they exceed a few KiB, rather than into `params`, so they are
deduplicated and compressed like any other content. Each op version defines which.

### Built-in ops for the first release

Each row is a frozen contract once released; params are listed in full.

**`splice@1`**: concatenation of byte ranges. Covers tar, cpio, stored zip members,
partition tables, gzip and zlib headers and trailers, ar, any fixed header, and a slice of one
object.

```json
"params": { "segments": [ [0, 0, 30], [1, 0, 81920], [-1, 0, 512], [2, 4096, 100] ] }
```

Each segment is `[input, offset, length]`: `length` bytes of input `input` from `offset`.
Input `-1` means zeros (offset must be 0). Output is the segments in order; their lengths
sum to `target.size`.

**`blockmap@1`**: a filesystem image as zeros overlaid with runs of its files' blocks.
This is today's `BlockMap`.

```json
"params": { "block_size": 4096, "runs": [ [2, 0, 0, 5], [10, 1, 0, 4] ] }
```

Each run is `[block, input, input_block, count]`: `count` blocks of the output from
`block` are blocks of input `input` from `input_block`. An input's last partial block is
zero-padded. Runs are sorted by `block` and do not overlap. Everything else is zero. When
`runs` is large it is moved into input 0 as a blob of little-endian int64 quadruples and
params becomes `{ "block_size": 4096, "runs_input": 0 }`.

`zstd-patch@1` (a zstd frame with the base as its raw dictionary, `zstd --patch-from`) was
removed before release: hdiffpatch@1 made smaller deltas of every real pair measured.

**`hdiffpatch@1`**: `inputs: [base, patch]`; output is `patch` applied to `base` by
HDiffPatch 5.1.3's `patch_single_stream` (what `hpatchz base patch out` does). `params: {}`.
The patch is HDiffPatch's single compressed diff, header `HDIFFSF20`, compressed with zstd
(compress type `zstd`, any level, window up to 2^30) or not at all, with a step of at most
64 MiB. Building reads the base at random and the patch once, in order. Pack's differ
(`hdiffz -m`) has no window: pairs are bounded by the delta memory budget instead.

An ext4 image is then two recipes:

```
image.img     = hdiffpatch@1(base, patch)
base          = blockmap@1(file1, file2, ...)      # virtual: never stored
```

**`zlib@1`**: `inputs: [uncompressed]`; output is that data deflated by the zlib
pinned in this module, with `params: { "format": "raw"|"zlib", "level": 0-9,
"window_bits": 9-15, "mem_level": 1-9, "strategy": 0-4 }`. The analyzer tries the common
parameter sets and proposes this only on an exact match: most deflate in the wild is plain
zlib at level 6 or 9, so this covers it with a recipe of a few dozen bytes. gzip is
`splice@1` of an inline header, a `zlib@1` (raw) object, and an inline 8-byte trailer.

**`preflate@1`**: `inputs: [uncompressed, corrections, index]` for deflate streams no zlib
setting reproduces. Spiked in `spike/preflate` (preflate-rs linked statically): 0.54% of
the compressed size across 1,479 real streams.

**`inflate@1`**: the unpack direction. `inputs: [source]` or `[source, index]`, `params:
{ "offset": n, "length": n }`; output is the raw deflate stream at that range of `source`,
decompressed. The index, a go-rapidgzip GZIDX file with sparse windows that its `Decode`
writes, lets a range decode from the nearest point before it.
A zip member's file is `inflate@1(zip)` at the member's data range, with no intermediate
object. Decode ops like this (and `zstd-decode`, `xz-decode`, `aes-decrypt` later) are
easy to freeze: the format fixes their output, so any correct decoder gives the same
bytes.

**`aes-cbc@1`** (built): `inputs: [plaintext]`, `params: { "key": "hex", "iv": "hex",
"mode": "cbc"|"ecb", "iv_prefix": bool, "padding": "pkcs7"|"none" }`. The store is trusted
storage, so the key is in the recipe: building an encrypted object needs nothing outside
the store, and a key lost elsewhere does not strand what was stored with it. CTR and GCM
would be ops of their own when something needs them.

**Secrets for analysis** (built). Building needs no keys, but finding them does. The CLI's
`-secrets DIR` or `$REASSEMBLE_SECRETS` loads a directory in the layout go-unbrick uses:
one hex file per key or IV, an IV's name having the word "iv", names pairing keys with
IVs; a library caller registers `aes.New(reg, aes.LoadSecrets(dir))`. The analyzer tries
each key and framing (paired IVs, zero IV, ECB, IV in front) on the object's head and
accepts one whose plaintext is a known format or structured. Verification cannot check
the key: decrypting with any key and encrypting again gives the same ciphertext, so the
choice rests on that test alone. Entropy is judged over distinct 16-byte blocks, since
ECB repeats a block wherever the plaintext does, and a wrong key turns those repeats into
repeated noise that looks structured as a whole. Of the framings that work for the key,
the one that gives a known format, or a first block whose bytes are as common as in the rest
of the head or in plaintext at large, wins, as only that block depends on the IV: a wrong
one makes noise of it. Where none stands out the best-named is a guess, which `rescan --redo aes --redo-better` finds from
stored plaintexts' heads, and replaces once a loaded IV does better.
Adding a secret is a reason to rescan: high-entropy blobs no key opened are recorded as
tried with the keyring's version, and a new key makes them worth trying again.

**Zip's traditional cipher** (built): `zipcrypto@1`, `{ "password", "header" }`, the
header being the 12 bytes in front of the data decrypted, so the op reproduces the
member's. The zip analyzer gives such a member the kind
`zipcrypto-<method>-<crc32>-<size>-<dostime>`, which carries what checking a password
needs. `analyze/zipcrypto` tries the secrets directory's password lists, then every
yymmdd date from 2000 to 2099 (some vendors lock a member with the package's build date, which can be read from the
package's name, a manifest or entry dates; trying them all needs none of that context). The header's check byte (the CRC's high byte, or
the DOS time's with a data descriptor; vendors use either, so both are accepted) rules
out all but about 1 in 128 candidates; the rest must inflate to the member's size and
CRC-32, which a stream from the wrong password rarely satisfies and usually fails early. A stored member's date candidate
must first decrypt to a format another analyzer sniffs, so that 280-odd survivors are not
each decrypted in full. As with AES, verification cannot check the password; the CRC is
the proof.

An opt-in `-search` password search (off by default, since a package's password is not
always short) follows, once the lists and the dates fail. First the cheap candidates the
CRC confirms in the same serial pass -- runs of digits (`0123456789`) and truncations of
the member's name, both patterns real packages have used. Then, over an in-memory copy of
the member (so the search runs across the CPUs without several readers racing on one), a
digits-only pass to `-search-numeric-maxlen` (10) and an alphanumeric one to `-search-maxlen`
(4). A deflated member, whose only check is a full inflate, is held to length 2 and to
1 MiB, following go-unbrick's bounds. The search's reach is part of the analyzer's
fingerprint, so widening it re-tries members left opaque on rescan.

Whatever opens a member -- a listed password, a date, or the search -- is remembered in the
store (not written to any secrets file) and tried first on every other member and every
later file ingested into that store, so one package's password opens its siblings without
re-deriving it, and a search is paid once. A remembered password counts toward the
analyzer's fingerprint, so finding one re-tries members left opaque before it was known,
and only those: a member already decomposed keeps its recipe and is not revisited.

The same store-note channel (`emit.Remember(ns, values...)` / `emit.Recall(ns)`, read across
every file, `store.AddNote` for a caller holding a value up front) is the general way to pass
data back for analysis. A consumer that knows how to carve a key out of one decomposed member
remembers it under a well-known namespace -- `aes.KeyNote`, `aes.IVNote`, `zipcrypto.PasswordNote`
-- and the matching analyzer, carrying none of its own, opens the encrypted sibling. A recalled
key counts toward that analyzer's fingerprint the same way, so injecting one reopens what was
left opaque before it was known.

An encoder that made one object mostly made the next, so `lz4` keeps the libraries it found
(`lz4.library`) and tries those before all it knows; as many frames come at once, one looks for its
library and the rest wait to try that. This changes how soon a library is found, never what is accepted:
every block is compared. So it is no part of a fingerprint, and a new one re-tries nothing.

## Store layout (filesystem)

```
STORE/
  store.db               SQLite, format in user_version:
                           blobs      blobs under 64 KiB, zstd when that saves 5%
                           recipes    (target, recipe id) -> zstd recipe JSON
                           settings   identity hash, alias kinds
                           aliases    (kind, digest, size) -> objects
                           paths      path key -> objects, oldest first
                           refs       named roots, e.g. releases/v1.2.3
                           analyzed   which analyzer@N has tried which object, with result
                           sketches   similarity sketch per blob, for finding delta bases
                           placed     planner@N that last placed each object, and its cost estimate
                           costs      measured build speed per op@N; access history per object
  blobs/9f/9f2c…[.zst]   blobs of 64 KiB or more, raw or seekable zstd
  cache/9f/9f2c…         copies of what is slow to build, evictable (see below)
  tmp/run-N/             files on their way in, of one open of the store
```

Each open of the store has a directory of its own under `tmp/`, and holds a lock beside it
(`tmp/run-N.lock`) for as long as it lives; directories are made and removed under another
(`tmp.lock`). So a directory whose lock is free is a dead process's, however recent, and goes when the
store is next opened, or before a `Join`. A lock on each file did not tell: a file has none between
its creation and its locking, nor between being closed and renamed into place. Files directly in
`tmp/`, of versions before this, still wait until unwritten for a minute.

One file per small object cost a 4 KiB block and a directory walk to list. At a million
objects (`spike/storebench`) files took 13.3 GB and 4 minutes to list every recipe; this
layout takes 7.8 GB and 0.4 s, looks up an MD5 in 20 µs instead of 380 µs, and leaves 10k
files. Each ingest is one transaction, so a crash leaves none of it half-indexed. The
state tables are a cache: dropping them only means analyzers retry. From the first
release, the format number is a frozen contract like an op version: readers support every
format ever written. Until then the layout changes in place.

Recipes and the store name objects by `id`: which hash that is, the store records.

### Other digests

The identity hash is the only address, but the digests people already hold for a file are
others: MD5 or SHA-1 in vendor release manifests, `md5sums` in deb packages, RPM headers,
download pages, advisories; git blob ids; S3 ETags; Dropbox content hashes; and the
checksums formats record beside compressed data (CRC-32 in zip, gzip, 7z and PNG, Adler-32
in zlib, XXH64 in zstd frames, XXH32 in LZ4 frames, CRC-64 in xz, CRC-32/BZIP2 in bzip2), by
which compressed data can be found without decompressing it. These are aliases, in one
table: (kind, digest, size) -> object.

- Ingest takes the identity hash alone, so its one read runs at that hash's rate. The
  alias step (`Archive.Aliases`, `AliasesFrom`; `reassemble aliases`; during `ingest`,
  `WithIngestAliases`, `--aliases`, on cores it leaves idle) takes every kind an
  object lacks, many objects at once
  (`-j`), each read once with every hash fed from that read, each hash on its own
  goroutine for a large object. A blob is read from the store; anything else is built,
  streamed. The identity hash is taken from the same read, and aliases are recorded only
  if it matches. Until the step has run, lookups by an object's aliases miss.
- Next (not built): aliases taken where the bytes already flow, so the alias step rarely
  reads or builds anything. On the trial packages it read 164 GB, 1.8x the input, most of
  it nested objects rebuilt from their recipes.
  - A streamed container's pass feeds each member's bytes to its alias hashers beside its
    identity hash, and the container's own from the same read.
  - A container read at random (ext4, a nested tar) is read once more in order, once its
    layout is known, each range routed to the hashers of the child that owns it; pieces
    that come out of order are held as `CopySegments` holds them for a build.
  - A child produced as a stream (inflated deflate output) is hashed as it is produced.
  - The hashers run on workers behind a bounded buffer, so the pass never waits on
    SHA-256 (240 MB/s a stream on the trial server, against a 900 MB/s pass); many small
    streams at once suit multi-buffer SIMD hashing. A child too large to keep up is hashed
    later from its scratch copy by the alias workers, while it is still in the page cache.
- Which kinds are taken is a store setting, all by default: a kind dropped is not taken, a
  kind added is filled in by the next run.
- They are never identity. Short checksums (32 and 64 bits) collide by chance, and MD5
  and SHA-1 by design: a lookup returns every match rather than guessing, takes a size
  (`crc32:HEX@SIZE`) to narrow them, and the CLI refuses to pick one. Recipe inputs and refs
  name objects by the identity hash only.
- They are computed from bytes, never copied from a header. A value a container declares
  (a zip's CRC and sizes may be zero, differ between its headers, or be false) is only a
  lookup key: a wrong one misses, it cannot make anything match the wrong object, and a
  match by a short checksum is a candidate, confirmed by the identity hash of the bytes
  actually read before anything relies on it.
- `get` and `verify` check the identity hash as they build; `verify -aliases` checks the
  alias rows too.

The same index lets analyzers skip work. A container that records its members' digests
(deb `md5sums`, RPM headers, Android OTA manifests) can look each one up through the
`Emitter`. A member already stored is referenced by its identity hash without being
extracted, and the verifying build still proves the reference right.

## Resolution

Building hash H:

1. Collect H's options: its blob (if any) and each recipe whose op is registered.
2. Cost of an option = the time to build it: the op's startup time plus `target.size`
   over its throughput, plus the cost of its inputs, computed recursively and memoized.
   A blob or a cached copy costs a disk read. Op speeds are measured (see
   [Build cost and caching](#build-cost-and-caching)). Ties break by recipe ID, so the choice
   is deterministic.
3. The graph may have cycles (a gzip built from its contents, and those contents with a
   recipe built from the gzip), so the search carries a visiting set and skips any option
   that leads back to a hash already on the path.
4. Build streams: each op writes its output to an `io.Writer` as it goes. An input the op
   needs at random (`blockmap` sources, an `hdiffpatch` base) is read directly if it is a
   blob or cached, and otherwise built into the cache first.
5. Every node's output is hashed as it streams. A mismatch (store corruption) fails that
   option and the resolver tries the next cheapest.

## Build cost and caching

Every recipe trades disk space for build time. How much time varies widely between ops.
In the preflate spike, rebuilding deflate ran at about 22 MB/s of compressed output, and
analyzing it at about 8.5 MB/s. `splice` and `blockmap` are limited only by disk reads.
So the store keeps built copies while it has room, and when it runs short gives up the
ones least worth their space.

**Measured costs.** Each op declares an initial estimate of its throughput and startup
latency. After that, every real build records what it took per `op@N`, per byte, as a
moving average in `state/costs.db`, so the resolver plans with this machine's numbers.
Time to first byte is kept separately from throughput. An op that must read all its
input before writing (preflate rebuilds a whole stream) has high time to first byte
even when its throughput is good, and a caller streaming a download cares about that.

**Copies.** The bytes of an object a recipe also builds can be kept under `cache/`, addressed
by its hash like a blob (`copies.go`, `CopyStore`). To a read it is one more option for that
hash, costing a disk read. It is a convenience, never what an object rests on: `store.db` does
not know of copies, and only reads for a caller (`Build`, `Open`, `OpenRange`, `Preload`) see
them. Were a copy taken for a blob, gc or pack could let go of what the object is built from,
and evicting the copy would lose it. So `verify`, `pack`, `gc` and `purge` plan without
them; a proof or a pack may still take bytes from one (Trash, below). A copy is hashed as it is written. One that reads wrong is dropped: a range is read again
without it, a whole read fails and the next is right.

**What is kept.** What is slow by its own op, not all that is built: a `splice` of blobs saves
nothing, and copies of everything would fill the disk. An op's estimate gives its rate, and
`FirstByter` how long a range may wait to begin. `DefaultRetainer` keeps what is built slower than 20
MB/s or may take over 1 s to begin: today that is `lzma@1`, about 1 MB/s a core. Of a package
spliced from such streams only the streams are kept, once, whatever packages share them.

**When.** As ingest, a rescan or a proof lets go of an object's bytes for a recipe, and as a
whole read builds it. `cache warm` makes what reads of an object would want.

**Room.** Copies are kept while there is room: `--tune copies` caps their bytes (no cap unless
set; 0 makes no more, and leaves those there are), and `copies-min-free` (10%) is the share of
the volume left free. When there is not, the one worth least a byte goes first:

```
value(x) = (seconds to build a byte of x) × 2^(-days since last read / 7)
```

A copy is not written if only ones worth more could make way for it, nor evicted if its object
no longer builds without it. What copies there are is known once for a `Store`, by all the
archives open on it; each goes by its own bounds. Ingest and `pack` trim copies as they end, so copies give way to
the store's own growth. Reads are not counted, only the last is known: a file's time.

**Pins.** `cache pin OBJECT` has copies of its slow parts never evicted, and with `--whole` of
itself. Pins count against the bounds, which they do not override: one without room is listed
as missing until `cache warm` finds some.

**Concurrency.** Concurrent requests for the same hash share one build. The first caller
streams it and the rest read its output as it is written to the cache.

### Consumer hooks: keeping copies

A consumer often knows what will be read often before it is. A `Retainer` (`WithRetainer`) is
asked of each object once its recipe is known, with the op, its rate and its time to first byte,
and answers drop, keep or pin. It takes the default's place; name `DefaultRetainer` too to add
to it. A read makes copies by it but pins nothing, which would wait for the store's write lock.

The rest of this section is not built: a policy asked *before* analysis, to skip an analyzer.
A map gzip that is identical across releases and served on every install costs a 12-minute
preflate rebuild per read if only its recipe is kept. Its decomposition saves nothing, because
the gzip itself dedups whole across releases.

Terms:
- A **stored blob** is the only way to get an object's bytes. It is never evicted.
- A **cached copy** is a kept copy of an object that a recipe can also build. The resolver
  uses it because a disk read is cheaper. The cache may evict it, once the object is
  checked to stay buildable without it (the planner's `without` check).
- A copy **pinned in the cache** is never evicted. It is pinned by `cache pin`, or by a hook.

```go
// CachePolicy classifies what ingest, rescan and compact meet. Several compose: any Defer
// defers. Policies are deployment choices, so they go on the Archive, not
// the Registry.
type CachePolicy interface {
	// Classify is asked once per object with Analyzer zero, then once per analyzer that
	// sniffed it, before that analyzer runs.
	Classify(ctx context.Context, c Candidate) Verdict
}

type Candidate struct {
	Path     []string    // container paths from the top object down
	Hint     Hint        // kind, Synthetic
	Size     int64       // -1 while a streamed object's end is unknown
	Head     []byte      // its first headSize bytes, as sniffing saw them
	Object   io.ReaderAt // nil while streamed: its bytes have not all arrived
	Depth    int
	Analyzer OpID // zero for the per-object ask
	Role     Role // the analyzer's: Expose or Compact
}

type Verdict struct {
	Defer  bool   // skip this analyzer for now; compact or a rescan tries it later
	Reason string
}

func WithCachePolicy(p ...CachePolicy) Option
```

**Where it is asked.** Before `decompose` tries an analyzer, and in `streamerFor`. On a
streamed object (the plain text of a deflate stream, piped) only the path, kind, a lower
bound of the size and the head are known. A policy that wants to look further answers Defer
there, and is asked again once the object has been copied to scratch and can be read in
place. Effort becomes a built-in policy: `EffortExpose` defers every Compact analyzer.

**What a pin does.**
- Ingest already has the object's bytes. It admits them to the cache instead of discarding
  them once a recipe verifies, and records the pin with its reason.
- Analysis still runs on the children, so they stay browsable, get aliases, and dedup
  against other releases. The policy may Defer the expensive analyzer that would rebuild the
  parent from its children: preflate on the map gzip's deflate stream, 64% of ingest CPU on
  the trial. `compact` computes that recipe later.
- `cache unpin` drops the pin. The copy then becomes an ordinary cached copy, evictable only
  once the object is buildable without it. If it is not (its forward recipe was deferred),
  `cache unpin` says so; `compact` first, or `cache unpin --compact`, makes the recipe.

**Recipes from parent to child.** A pinned parent is read at disk speed. Its children
should be too, rather than only through the forward chain. Ingest gives each child of a
pinned parent an extra recipe from the parent, beside its own:
- a member of an uncompressed container: `splice@1` with one segment, the member's range
  of the parent;
- a deflate stream's content: `inflate@1(parent, index)`. The second input is the stream's
  go-rapidgzip index (sparse windows: go-reassemble is the index's only reader), recorded
  by the decode that analysis already does. inflate@1 is `Ranged`: a range decodes from its
  nearest index point.

Both ops are `Ranged`, so a file in a tar in a pinned gzip reads by decoding just its range.
The resolver picks per read between the child's own blob, its cached copy, the recipe from
the pinned parent, and the forward chain. The index is an object like any other, so gc
keeps it while a recipe needs it.

**Cost.** A pinned object costs its bytes on top of whatever its children cost. It is worth
it for an object read often, expensive to rebuild, and identical across releases. When such
an object changes, the new release stores it whole again: too large for pack's deltas.
Pins count against the cache budget like `cache pin`'s.

**Order of work.**
1. `CachePolicy` with Defer, Effort as a policy.
2. Ingest records the parent-to-child recipes for children of pinned parents, keeping the
   index from its decode (`inflate@1` takes one, and an `inflate@1` view gets it already).
3. `compact` computes deferred forward recipes; `cache unpin` checks buildability.

## Choosing what to store

Every object reachable from a ref has to be buildable from what is in `blobs/`. Within
that, the store chooses which objects to keep as bytes (the *anchors*) to minimize

```
stored bytes + rate × Σ (expected reads × build time)
```

`rate` is an exchange rate between space and time, set per store (proposed default: 1 MB
stored is worth 1 s of build time per expected read). Cached copies do not count: they
come and go with free space. This is the long-term layout the cache sits on top of.

The exact optimization is a hard problem on a graph this size. A greedy pass is enough:

1. **Identical bytes are shared first, in the form they arrive in.** A zip, deflate stream
   or file seen before is already stored, whatever its form. Two zips that carry the same
   member compressed the same way share that deflate stream as one object, with no
   preflate involved.
2. **The packed form is the default anchor.** A container whose contents nothing else
   uses is kept whole. Reading it needs no build, and its contents stay addressable
   through unpack recipes (the same files can be found by hash, MD5 or path).
3. **The unpacked form becomes the anchor when its sharing pays for the repacking.** Some
   content is also needed elsewhere in plain form (the same file inside an ext4 image), or
   packed differently (zlib -9 in one zip, -6 in another). The choice for the archive is
   then between:
   - keeping it whole, with every other user of those files unpacking them from it on
     each read; and
   - storing the shared files unpacked and the archive as a recipe, so that reading the
     archive pays for repacking (preflate) instead.

   The more containers share the files, and the more they are read, the more the second
   wins: the files are stored once rather than once per packed form, and unpacking stops
   being repeated for every user. An archive whose files are shared little stays whole.
4. **Content expensive to unpack is kept unpacked** if it is read often, by the same
   rate: a hot file under xz, or under an encrypted layer, is worth storing plain.
5. **Whole-container deltas compete with unpacking.** For an uncompressed container with a
   similar predecessor, the candidates are the container deltaed whole and the container
   unpacked (its contents shared or deltaed one by one). Both are priced with the same
   formula. A whole delta is usually cheaper to build: one decode instead of a block map
   over thousands of files. It is often smaller too, when the files stayed at the same
   offsets. Unpacking wins when the contents are shared with other containers, or when
   the files moved around inside the image, so that a delta finds little in place.
6. **Small wins are not taken.** Running preflate on a lone 742-byte stream, to save 7%,
   costs a build on every read for 50 bytes. The rate rejects it: the stream stays an
   anchor, and its contents remain addressable through `inflate@1`.

**Example: two releases of a zip.** Release 1, `a.zip`, arrives first: nothing else
shares its contents, so it is stored whole. Release 2, `b.zip`, differs in a few files:

```
b.zip = splice@1(a.zip, headers', D2')    # unchanged members' streams are ranges of a.zip
D2'   = preflate@1(F2', corrections, index) # the changed member's deflate stream
F2'   = hdiffpatch@1(F2, patch)          # its file, as a delta against release 1's
F2    = inflate@1(a.zip, offset, length)  # release 1's file, unpacked on demand
```

`headers'` holds b.zip's local headers and central directory, as an object since it is
over 4 KiB.

Storing `b.zip` costs its headers, one set of preflate corrections and one small delta.
`a.zip` was never decomposed and still reads at disk speed. Each read of `b.zip` costs
inflating one member of `a.zip` and one preflate rebuild. If `b.zip` becomes the hot
release, the cache or re-anchoring by `pack` makes it cheap.

**Anchors move.** `reassemble pack` reruns the greedy pass over the whole store as reads
and new releases change the picture: it promotes a file to an anchor when a second
container starts using it, and turns an anchor virtual when what replaces it has been
built and verified. Before removing anything it checks that every ref is still buildable
from what remains.

## Re-planning

Three things improve independently over a store's life: the choice of recipe at read time,
the analyzers that find recipes, and the planner that chooses what to store. Each has its
own way of reaching objects stored under an older version. None of them rewrites a stored
recipe. Recipes are immutable, and their ops are frozen, so an old recipe stays valid.
Improving means adding a better option, verifying it, then removing what it makes
redundant.

**Read-time choice needs no re-planning.** Which recipe builds an object is decided on
every read, from the recipes that exist, the ops registered and the costs measured now. A
faster op version, a newly cached input or better measurements apply at the next read.

**Analyzers: rescan.** A recipe records the analyzer that found it (`meta.analyzer`), and
the `analyzed` table in `store.db` records every analyzer version that left each object
opaque, under the kind of hint it had: `aes@1#<fingerprint>` for one whose results also
depend on a keyring, with `+<hash>` for the analyzers it consulted to prove a key (a
`Consulter`; the note `reassemble.consulted` lists each set), so that one registered since
re-tries only what it can change, and `raw` for an op's own encoding (`Emitter.Raw`), which is never
analyzed. `rescan` targets:
- blobs that the current version of some analyzer accepting them has not tried, which
  includes the opaque leaves earlier analysis left behind (a zip's deflate streams, before
  a deflate analyzer exists), and blobs pack has since stored as deltas, which are built
  to be analyzed, the new recipe beside the delta;
- objects whose recipes all came from an older version of an analyzer that still accepts
  them: `tar@2` may decompose sparse files that `tar@1` left in the residue. The new
  recipe is added beside the old one, and the planner decides what the change frees.

Priority goes to what pays most: the most stored bytes per object, reached by the most
refs.

**The planner: pack.** The storage planner (anchors, delta bases, permanent blobs) is
versioned like an analyzer, `planner@N`. For each object, `state/` records the planner
version that last placed it and the cost it estimated then. `pack` re-plans:
- everything, when the planner version changes;
- otherwise only what may have moved:
  - new objects, and objects that rescan gave new recipes;
  - objects under refs added or removed;
  - objects whose read rate or measured build cost has drifted past a threshold
    (proposed: 2×) from what their placement assumed.

The planner's decisions are visible only as which blobs exist, so carrying out a new plan
means promoting and demoting anchors, each verified before anything is deleted.

Ingest decides with only what came before. Release 1 is kept whole because nothing yet
shares its files, and `pack` revisits that when release 2 arrives. Greedy decisions at
ingest are made globally good by later passes, not by ingest seeing the future.

**Judging a change.** `pack --dry-run` reports stored bytes and expected build time
before and after, so a new planner version can be measured on a real store, or a copy,
before it moves anything. The same figures in `stats` show whether a release of the tool
made a store smaller or faster.

**Old recipes are kept.** A recipe nothing chooses costs a few hundred bytes, and it is a
fallback when an op is unregistered or a key is lost. `gc -prune-recipes` drops recipes
that a cheaper recipe for the same object dominates: one that needs no input the cheaper
one does not also need. Recipes whose op is not registered are never pruned: the
consumer that wrote them may register it again. `gc -prune-superseded` drops an older analyzer
version's recipe where a newer version's is proven and builds the object without it: the
members it alone had, perhaps misread, then go too. Until then listings use the newer's.
It drops pack's delta of an object that an analyzer has decomposed since, on the same terms:
the delta stood in for a blob, and `rescan` leaves it beside the new recipe.

## Ingest and rescan

Ingest of a byte stream:

1. Take the identity hash, in place where the reader allows and otherwise while spooling
   to a temp file. If the store already has the hash, stop. Aliases are the alias step's,
   after (see [Other digests](#other-digests)).
2. Run the registered analyzers whose `Sniff` accepts the first bytes and size (with any
   filename hint from the parent's `entries`), in priority order.
3. The first analyzer to return a proposal also emits its children (as section readers of
   the original wherever possible, so nothing is copied), and the unpack recipe for each.
   Each child is analyzed recursively, so each analyzer handles one layer: zip emits a
   deflate stream, the deflate analyzer turns that into a file, the ext4 analyzer turns
   that into files.
4. Build the proposal and compare hashes, or prove it without building (`prove.go`): a
   splice streamed from the pass, from the pass's spans
   ([streaming-ingest.md](streaming-ingest.md)); a splice or blockmap, from where in the
   original its children were read (a section of it, or `Pieces` of it), its other bytes
   compared; an aes-cbc, from its plaintext having been read through the op's own
   inverse. On a match, store the recipes in both directions.
   On a mismatch or error, record the analyzer's failure in `state/`.
5. Decide what to store as bytes (see [Choosing what to store](#choosing-what-to-store)).
   Children that are not stored stay virtual, reachable through their unpack recipes.
6. Limits apply throughout: depth, total expansion ratio, child count and memory. Ingested
   files are untrusted: zip bombs and self-nesting archives are expected.

A container's members are ingested concurrently (`Emitter.ChildAsync`, up to
`WithConcurrency`, a member with no slot free run by its caller so nesting cannot
deadlock), and its proposal lists them in order, so the store is the same as one at a time.
What one member teaches another (`Emitter.Remember`) then arrives in no fixed order, so an
ingest that remembered anything retries what it left opaque, with refreshed analyzers, until
nothing new is learned: a key opens its sibling whichever is read first.

**Rescan** runs ingest's steps 2–5 again on stored objects, for analyzers or analyzer
versions that have not seen them. What it targets is under [Re-planning](#re-planning).
This is how old objects benefit from a new format: register an analyzer, run
`reassemble rescan`. `RescanOf` does the same for chosen objects only, such as the files
someone is browsing, ahead of a whole-store rescan running beside it: an object one of them
is working on, the other waits for, then skips.

**Joins.** Files stored cut into parts (`X.001`, `X.002`; from `X.000`; or `X.db`, `X.001`, as
SQLite's multiplexor names them) are joined at the end of a rescan (`joins.go`), whichever
containers hold the parts, at one path in each. A wrong join loses nothing, its parts still
rebuilding exactly, but shows a file that never was, so all of these must hold:

- the parts are numbered without a gap, each as large as the first but the last, which is no larger;
- an analyzer that sniffs the first part says the file is of just their total length, by what
  the file itself records (`Joinable`: ZIPVFS's header, its data area's end rounded up to a page,
  exact for each of 162 databases seen; zip's end record), and that the first part alone is not;
- no other set of parts with that first part passes;
- that analyzer decomposes the joined file.

The joined file J is then a `splice@1` of its parts and a view of the first, and each part becomes a
`splice@1` range of J, its bytes going if J builds without the parts. The two form a cycle, as
a gzip and its contents may. J is offered to later analyzer versions as a blob pack replaced
is. A set that failed is recorded on its first part (kind `#join`), under the analyzer's key,
and tried again only once that changes. Ingest does not join these: parts may come in any order.
The mount does, once all is quiet (`JoinParts`).
Not joined: parts of three or more where several releases have middle parts of one size, as
nothing says which go together; gzip, whose length only a full read would show.

Parts of a split sparse image (`X_sparsechunk.0`, `.1`, …) are each a whole sparse image of a span of
the file, and say where it goes (`Overlayer`). J is a `splice@1` of the spans, zeros between them,
and is a view of the first span (`overlays.go`). The set is what one container holds, not whatever
has the names: every release calls its parts the same, and nothing in the parts tells that the last
is missing, but a container is whole. So loose files are not joined. The parts must be numbered from
0 without a gap, declare one size, and their spans follow each other; and an analyzer must decompose
J, or the set is tried again once any analyzer changes. Reading where each part goes may rebuild much of
an image, so what the parts came to is recorded on their container (kind `#overlay`) at once: a search reads
only those of containers not looked at before, and one cut short goes on from there.

As a container is whole once read, ingest joins these itself (`joinSpans`): a span is stored as it
is, not analyzed, and once the container's recipe is, the spans are laid out and J decomposed, so
nothing packs or decomposes a span only for it to go. One stored already as a range of an earlier
file, as most are of a release much like the last, is read from the scratch copy of its part till then
(`holdSpan`), within `alias-pin`: built, it would be twice, each time compressing again what it holds.
Spans that make up no file are analyzed at the
end of the ingest, as if they were not parts. A rescan that decomposes a container does the same, the
spans left analyzed before it goes on to the next. Rescans still look: for what older versions stored.
What a part or a set of them says of itself is kept in memory (`overlayOf`, `askParts`), so only the
first search after a start reads them.

A split zip (`X.z01`, `X.z02`, …, `X.zip`; APPNOTE 8.5) says how it was cut (`Splittable`): its last
part says how many there are, and its directory which part, and where in it, each member starts.
So its parts may differ in size, and the proof is of everything: the marker, each local header
against the directory, each member inflated to its size and CRC-32, and nothing between them, in
the one pass that hashes J. `X.zip` with no `X.z01` beside it is any zip. The offsets are by part, so the
analyzer needs the parts' sizes, which J's join recipe keeps (`Parted`): J without it is opaque.
Refused: encrypted members and methods but stored and deflate, which the proof cannot read, and a
zip merely cut up (all on disk 0), unless named `X.001`.

A caller that knows the parts and their order joins them with `Archive.Join`, by nothing but their
hashes: only a `Splittable` format, up to 4,096 parts, no more than 64 of them open at once. It needs
effort full or expose: at store no analyzer runs, and it fails with `ErrNoSplittable`; only an
`UnjoinableError` means the parts are bad. It returns J, whose members `MembersIn` lists. Repeating it gives the same; killed, it starts over, finding the
objects it had stored. The parts need refs until J has one, which then keeps them.

`JoinOptions.Destroy` names parts whose blobs are destroyed, not trashed, or every split download
would take its space twice for the retention. The caller names those its own ingest stored first
(`Stored`, not `Existing`); the store cannot tell, and any other goes to trash, as J's own blob
does. Checking the index, as before a blob goes to trash, is not enough here. Each part is rebuilt
as purge rebuilds an object, in one archive with every part's blob hidden from it, and in the
commit that deletes, what that read is looked up again. If a part does not build, `Join` fails and
no part goes. The rebuild is outside any batch, so other writers go on; killed there, the next
`Join` finds the parts joined, and proves them again. Joining 66 parts of 805 MB on an M-series
Mac: stored members 1.3 s without and 1.8 s with, deflated ones 12 s and 21 s (CPU 94 s and
139 s), peak memory about the same.

**Members.** A gzip of several members is one file (RFC 1952 2.2), such as an image compressed in
chunks, and each member's content only a part of it. Once the gzip has its recipe, on ingest, the
archive makes the whole of the contents (`members.go`): a `splice@1` of them, a view of the gzip by
`members@1` named as a member's content is, decomposed as any file. If an analyzer takes it, the
contents become ranges of it, as a joined file's parts do; if not, it stays a splice of them.
Nothing is inflated again but a member no analyzer decomposes, which is decoded by `inflate@1`.
The analyzer reads the contents where they are, never a copy of the whole: 23.6 GB, nearly all
zeros, in 176 members took 15 s more than the gzip alone.

- Each content must match its member's CRC-32 and size, which nothing else checks. If one does not,
  or what follows the last member starts as another (one cut short in its header), there is no view.
  Zero padding and bytes of no member after the last are left out. Apple and GNU gzip, pigz, 7-Zip,
  zstd, Go and Python all join members and fail on a wrong checksum; for a last one cut in its
  header all but pigz fail. They differ on zeros between members: Python goes on past them, as here,
  and the rest stop, giving only what precedes them.
- The contents are marked synthetic, but for a named member's after the first, or the first's if the
  second is named: files compressed one by one and put end to end.
- The gzip is recorded as tried (kind `#members`), so a rescan does this once for a gzip stored
  before, from its recipe: one of a single member is known by its recipe's one entry, and not opened.
- An analyzer says which of its files' members make one (`Concatenator`): gzip does, and
  `zlib-stream` does not, as nothing says its streams are one file.

**GC** keeps everything a ref reaches through any of its recipes' inputs, or reached until it
was moved or deleted within the store's retention (`Store.RefLog`; 30 days), and removes the
rest: blobs, recipes, and the digest index, paths and analyses recorded for them. Keeping
only what the cheapest resolution of each ref needs would free more, but deleting a reached
blob needs the recipe replacing it built and verified first.

**Trash.** What GC, pack, a rescan or a prune deletes goes to trash (`Store.TrashBlob`,
`TrashRecipe`): in one transaction its row moves to the trash table, with a small blob's bytes
or the recipe's body, and once that is durable a large blob's file is renamed to
`trash/9f/<hash>.<when>.<random>.<why>[.zst]`. A crash between leaves the file where it was,
and the next deletion or open moves it. Each deletion is an entry of its own, so an object
deleted twice, in either form, is there twice. Reads for a caller and
`verify` never use trash: a wrong deletion must show while it can be undone. A proof, an alias pass and a
pack's diff do (`spare.go`), to save building an object the store has a proven recipe for: its bytes are the
same wherever they are. They take it only beside a way to build it from the store, so what only trash has still
does not build, never one trashed as `damaged` or `replaced`, and build it after all if it is purged meanwhile.
How pack stores a delta goes by the store alone: chunks are for a base cheap to read at random, which one in
trash is only until it is purged. Two kinds of bytes never go there, but are
destroyed once proven: those an ingest kept for a proof, which the store did not have before, once
the proof has rebuilt them; and the parts a caller of `Archive.Join` names
(`JoinOptions.Destroy`), which it brought and can get again. The commit that deletes their row notes the file in `destroying`, and it goes once that is durable, tried
again every 30 s while a reader holds the checkpoint back. Destroying takes a permit
(`internal/purge`) few passes have.

**Sweep** (`Archive.Sweep`) destroys files under `blobs/` that are no row's, `destroying` being
once kept in memory only, and an adoption cut short leaving its file. It judges each under the
write lock, which an adoption holds from its rename to its commit, and keeps those of objects
that do not build, by the index, from proven recipes.

**Restore** (`Archive.Restore`, `RestoreSince`, `RestoreMissing`) undoes deletions, one commit
each, so one cut short is run again. A blob is hashed in trash first, and a damaged copy passed
over for the one before it; a stored copy is hashed too, and if it is bad, changes places. Named
objects bring back what they need to build. Disproven recipes come back only by name, and they
and any trashed before their proof (reason `unproven`) come back provisional, with the object's
bytes, never as proven. `RestoreMissing` is for a `store.db` older than the files: it lists the
files in `trash/` no row names, by their names, then gives each blob whose file is missing the
copy there.

**Purge** (`Archive.Purge`) is the only thing that destroys what is in trash, and nothing calls it but its user;
a test reads the source for any other that could, and for who may destroy what never was there: a
proof's bytes, a joined file's parts, and what sweep finds. It works on what is past the retention:

1. All that refs, and logged refs still kept, reach must build by the index, files' sizes
   included. If not, nothing is destroyed.
2. What each reached object has expired goes, under the write lock, if it still builds by the index:
   every recipe names its inputs by hash and was proven, or made of hashed pieces, when it was stored, so
   what is built from proven recipes is right while blobs keep their bytes, which is the disk's to do.
   With `Rebuild` it is not trusted to: each such object is first rebuilt whole by an archive of its own, with
   no cache, blobs read afresh from disk and provisional recipes left out, and its hash checked.
   Then, under the write lock, every blob it read (file, size, modification time) and recipe it
   chose from is looked up again; changed, it is rebuilt again; as it was, the expired entries go.
3. Entries of other objects go once nothing wants them: following inputs of recipes stored and
   in trash, and views, from refs, pins, and every object with an entry not yet expired. So what
   a deleted recipe needs outlasts the recipe, and an object is restorable whole or not at all.

The first object that does not build stops it. Files are unlinked only when a checkpoint has
made durable both their rows' deletion and all that proved them unneeded; a crash before leaves
files without rows, which are given rows, and wait out the retention again.

`TestKilled` (`builtin`) does all of this in random order, in one process or two at once, each
killed at a random commit, rename or unlink (`internal/killpoint`); after each, every ref, and
every logged ref still kept, must build. It does not cover a power loss, where writes not yet
synced go too. Nor does purge see a disk that returns, from its own or the system's cache, what
it can no longer read.

## Deltas between similar objects

Decomposition only shares content that is byte-identical. Most of what differs between
two releases is a file that changed a little: `libfoo.so` rebuilt, a config with one line
edited. Storing such a file as a delta against its predecessor is a second source of
savings, and it needs nothing new in the recipe format: the delta is a recipe like any
other, `hdiffpatch@1(base, patch)`, verified before it is stored.

Deltas need uncompressed bytes. Two compressed packages that differ a little have almost
nothing in common byte for byte; the files inside them do. So a compressed container is
never deltaed itself, only what unpacking it yields. The base need not be stored as bytes:
it may be a file unpacked from a container kept whole, as in the zip example under
[Choosing what to store](#choosing-what-to-store).

An *uncompressed* container (ext4 or FAT image, tar, cpio, raw disk image) is different:
it can be deltaed whole against its predecessor, and that is often cheaper than unpacking
it. Release 2's ext4 image as `hdiffpatch@1(release 1's image, patch)` is one recipe and
one sequential decode, with the filesystem metadata covered by the same delta. The
alternative is a block map over every file, a delta per changed file, and a metadata delta
on top. Both are candidates, and the cheaper one by the store's cost function wins (rule 5
under [Choosing what to store](#choosing-what-to-store)).

**Finding a base.** For each new object (a file, or an uncompressed container), candidates
come from two places, in order:

1. Same path: an object whose `meta.entries` path matches, under an earlier ref of the same
   name family (`releases/v1.2.2` for `releases/v1.2.3`). Cheap, and right most of the
   time.
2. Similar content: signatures per object of 64 KiB or more (`internal/minhash`: 128
   minima over sampled 64-byte windows, and 128 over 32-byte ones, 2 KiB) in the store's
   `signatures` table, and their 128 band keys (bands of 2) in `bands`, an exact-match
   index: objects sharing a band key are candidates, the 3 sharing most.

**The encoder.** HDiffPatch's in-memory diff (`hdiffz -m`: a suffix array over the base,
then covers), patch compressed with zstd level 9 (`internal/hdiffpatch`, vendored, cgo).
Against the target compressed alone at zstd -9, on real map files from two
releases, it beat every zstd option tried (`--patch-from --long` at -19 included):

| pair | alone | best zstd delta | hdiffpatch (Xeon E5-2698 v4) |
|---|---|---|---|
| VIT_NA.hafls 25 MB | 16.7 MB | 1.64 MB | 1.26 MB, 1.8 s |
| SYMBOL_48.hafmma 47 MB | 4.04 MB | 235 KB | 144 KB, 1.4 s |
| POI_MATCHINFO 121 MB | 84.1 MB | 43 MB | 28.8 MB, 29 s, 690 MB |
| NA_POIFRAME 537 MB | 271 MB | 173 MB | 97 MB, 110 s, 2.9 GB |
| VIT_NA.hafp08 625 MB | 385 MB | 21 MB | 12.3 MB, 28 s, 0.9 GB |

klauspost's encoder (the removed zstd-patch@1's in-process differ) cannot take a pair over its 512 MiB
window at all. Locally, a Go binary against its predecessor (18 and 21 MB) made 9.18 MB
against zstd-patch's 9.74 MB (alone 12.9 MB); small text files (3–60 KB of source and
Markdown, edited) made patches 10–20% larger than zstd-patch's, a few hundred bytes each:
zstd compresses new text against the base, HDiffPatch compresses it on its own: too little
to keep a second delta op for.

The diff holds base and target in C memory, which it scrambles, plus 5 bytes a byte of base
(9 from 2 GiB) and zstd's encoder: 5.07×base beyond the inputs at peak RSS for similar
inputs of 16–512 MiB, 3.6× for unrelated ones (`spike/hdiffmem`; `hdiffpatch.DiffMemory`).
Building a patch reads the base at random (from a temporary file if it is not stored) and
the patch once in order, holding about 10 MB. The patch format is HDiffPatch's single
compressed diff (`HDIFFSF20`), byte for byte what `hdiffz -m -SD -c-zstd-9-23 -p-1` writes;
fixtures include patches upstream's `hdiffz` made, compressed and not.

**The cascade.** Every candidate passes cheapest checks first, and pack reports how many
stopped where (`PackReport`):

0. Free: sources as above, chain depth, a base within 8× of the target's size either way
   (a far smaller base cannot halve it; a far larger costs by its own size), both under
   2 GiB, and the pair's estimated memory within the delta budget (WithDeltaMemory, C
   allocations counted). At the default 4 GiB that admits pairs of about 600 MB each.
1. Signatures: a base found by content must score `contentSimilar` (0.02), the greater of
   its 64- and 32-byte windows' estimates. A base at the target's path is not gated: on a
   ground-truth set of twelve real pairs, all nine same-path pairs were related (the full
   diff beat alone on each, 3.6% to 55%), including one that scored 0.000 at 32 bytes and
   0.008 at 64 (40%); the three pairs of different files scored exactly 0 at both. Values
   changed every few dozen bytes (a table's new release) spoil every 64-byte window but
   not every 32-byte one: a POI pair scored 0.055 at 64 bytes, 0.164 at 32, and diffed to
   34%. A target of 64 KiB or more is then encoded against its most similar base only (a
   peer on a tie, the newest), a smaller one against all.
2. (Dropped.) HDiffPatch's stream diff (`-s-64`, zstd -3) is cheap, about 35 MB and a
   tenth of the full diff's time, but it misses approximate similarity: POI, a SQLite
   database and the 0.000 pair came out over 87% of the target alone where the full diff
   gave 31–40%. `hdiffpatch.Screen` stays, unused by pack.
3. The full diff, stored if under half the target compressed alone (zstd -9, measured only
   then). mid12 and mid42 of the ground truth, 54–55%, cost an encode and are not stored.

**Bounding rebuild cost.** A delta's base may itself be a delta. Chains are capped (proposed:
depth 8, as git caps pack deltas), and the resolver's cost model already charges for every
link. Bases are chosen among objects that are cheap to build. A hot base is kept in the
cache. Which way the chain runs is an open question below.

**Freezing is cheap.** Building a delta only decodes it, and the patch format fixes the
patcher's output. The encoder that chose the delta can change freely, and so can the
base-selection logic, since neither runs at build time.

**When it runs.** In `reassemble pack`, a pass of its own run whenever there is time, like
`git gc`; ingest makes none unless asked (`ingest -deltas`). Same-path search was meant
to be cheap enough for ingest, but on a 40-core server without SHA instructions it was
most of a 4 GB tar's ingest (154 s, against ~25 s for the others), and peaked at
7 GB of memory, to save 0.3 GB of a 40 GB store. `pack` searches path groups in parallel
under the delta memory budget, and records each blob searched in vain with its bases, so
a second pack with nothing new searches nothing.

### Executables: transform, then delta (from Courgette)

A rebuilt executable differs all over, not in one place. Two builds of portable-ruby's
`ruby` binary (4.0.8 and 4.0.9, 13.4 MB, arm64 Mach-O) are the same length, yet 46% of
their bytes differ, because every reference to code or data that moved has a new address.
A zstd delta still costs 405 KB: 11 times better than the 4.6 MB of storing it compressed,
but most of it spent on addresses.

Chromium's Courgette (and its successor Zucchini) shrinks that by changing what is
deltaed. It *disassembles* both binaries just far enough to find every absolute and
relative address (from the relocation table and branch instructions), replaces each with an
index into a table of targets, and *adjusts* the new binary's indices to match the old
one's, so that a call to the same function reads the same in both even though the function
moved. The delta is taken between the two encoded programs and is small. Applying it
reverses the steps: encode the old binary, patch, *assemble* back to machine code.

That is three recipes, and it fits the split between ops and analyzers:

```
new.so      = assemble-elf-arm64@1(new.prog)         # pack: encoded program to binary
new.prog    = hdiffpatch@1(old.prog, patch)
old.prog    = disassemble-elf-arm64@1(old.so)        # unpack: binary to encoded program
```

- **Only the transforms are frozen.** `disassemble` and `assemble` must be exact inverses
  and deterministic forever, like any op. The *adjustment*, which decides how well the
  indices line up, runs only when the analyzer makes the delta: the new program records its
  own index-to-address table, so assembling it needs no adjustment. A better matcher later
  makes better deltas and never invalidates old ones.
- **Verification covers the transform too.** Each candidate is built and checked like any
  recipe, so a disassembler that misreads an instruction costs a larger delta or a
  rejected recipe, never a wrong file.
- **Per format and architecture.** Embedded images are mostly ELF on arm64 and arm32. Courgette
  handles 32-bit x86 PE and ELF; Zucchini covers PE, ELF and DEX on x86, x64, ARM, AArch64
  and Dalvik. Neither handles Mach-O, the format of the measurement above. These ops come
  after plain deltas, in the order real archives show they pay, measured as delta size
  against the plain hdiffpatch delta.
- **Ensembles are already here.** Courgette's ensemble finds executables inside a larger
  file and patches each. Decomposition does the same, recursively, so an executable
  inside an ext4 image inside a zip is an object like any other.
- **A cheaper middle step.** bsdiff's approximate matches (bytes added to a base, not only
  copied) absorb addresses shifted by the same amount without parsing anything. A
  `bsdiff@1` op is worth measuring against `hdiffpatch@1` on the same binaries before
  writing disassemblers. (HDiffPatch, `hdiffpatch@1`, is bsdiff's lineage: covers, then
  the new bytes as differences from the old.)

### Chunked deltas, placed by anchors

A delta built whole reads its whole base, held in memory, for any range of its target, and is
diffed as one search, whose memory grows five times the base. From `DefaultChunkMin` (16
MiB, `--tune delta-chunks`) pack instead cuts a target into 4 MiB chunks and stores it as a
`splice@1` of `hdiffpatch@1` chunk deltas, each against a window of the base, a `splice@1` of
base ranges (`chunkdelta.go`): a range builds only its chunks from a few MB of base, and the
chunks diff in parallel, each on one thread, up to pack's concurrency and what the delta
memory budget holds, each budgeted about 150 MB whatever the pair's size. The budget lets
any search that fits go ahead of a large one waiting (`membudget.go`). A spread sample of
chunks is diffed first, in place of the probe. Every op is Ranged; nothing new is frozen.
Windows are placed by anchors: content-defined points (`internal/anchors`: the least 16-byte
span hash in each 16 KiB window, keyed by the least span hash in the 256 bytes after it),
recorded per object by pack's signing, about 0.17% of the data. A window is 256 KiB either
side of where most of the chunk's anchors found in the base say it sits, one range; a chunk
with none, at its position scaled by the sizes, at most 4 chunks. On four trial pairs of
0.6-2.0 GB that took a third of the CPU of whole diffs for the same delta bytes
(chunkdelta.go). Padded ranges for a chunk's other matches as well, up to 4 chunks, saved
0.07% of those bytes for 54% more CPU, and made a read decode up to 13.6x the target in base
frames, against 1.4x (internal/chunkwin). On Go release pairs
(spike/chunkdelta) chunked deltas cost 0-3% on binaries, 5-14% on text, found content moved
far that position-placed windows lost, and diffed 2-3x faster in parallel. Chunks need a base
whose ranges read without building it whole (a blob, or Ranged ops down to blobs): against a
whole delta every window would build it. So a target already a window's base is chunked
whatever its size, when pack later makes it a delta, and a target whose base is a whole delta
is diffed whole. Nor does a rescan that decomposes a window's base into what only builds whole
delete its blob, until what is read through its windows is decomposed too (`windowsNeed`; the
blobs kept are in the note `reassemble.windowed`). A whole delta pack would now chunk (the size lowered since it was made) is
diffed again in chunks against the same base, and replaced if they come within 20% of its
patch (and 128 bytes a chunk); one kept whole is not tried again against that base at that
allowance.
Pack also drops a pair before its probe, diff and alone measurement when the base holds under
`DefaultAnchorCut` (0.25) of the target's anchors, for a target of `DefaultAnchorMin` (16)
anchors or more. On a trial pack (2026-12-18, 41 min on 16 workers), of 2,023 such pairs, a
cut at 0.25 saved 25% of the pairs' time (about 3 min of wall time) for 26 deltas lost, 133 MB
they would have saved; 0.2 saved 2.2 min for 28 MB, 0.3 4 min for 302 MB (one delta of 156
MB). Over 0.5 of anchors held, 709 of 718 pairs made a delta. Both are `--tune` settings
(anchor-cut, anchor-min); `go run ./scripts/anchorstats` measures them again from a pack log
run at anchor-cut=0, which logs every pair's share beside its outcome.

Anchors also find bases. Pack's signing indexes a sample of each object's anchor keys in
the store, at most 256 (`anchors.Sample`), each standing for as many as it was sampled from
(`AnchorHolders`: objects ranked by the target's keys they hold, so weighted, a key more than
8 objects hold not counted). Indexing every key took a page write per 8 KiB signed; on
spike/baserecall a cap of 64 found every base the whole index did, 16 all but one of 108.
A store indexed otherwise is indexed again from its signatures' keys, reading no blob. Content search asks it beside the minhash bands, up to 3 candidates each. For a target pack has signed (64 KiB and more), content search is the only source of
bases; the target's path is only for smaller ones, which have neither signature nor anchors.
Minhash's features are 32- and 64-byte windows, which an edit every 30 bytes leaves
none of; anchors are made of 16-byte spans, about half of which survive (spike/baserecall:
15 of 15 such bases found against 0). A candidate found by anchors skips minhash's floor,
and the single base a large target is diffed against is the one either measure says holds
the most of it. Each pair's log says which search proposed its base, and whether the
base is at the target's path, which the path would have found too; anchorstats reports both.

## Patches between releases

A store holding releases A and B already holds, in its recipes, how B is built from what A
provides: the second release of the README's example added 0.4 MB to the first's 14.3 MB. A
patch from A to B is that difference, packed for a receiver who has A and not the store:

- **Export** (`export --have A B...`, bundle.go): walks B's graph choosing for each object the
  option that sends least, "what the receiver has" costing nothing, and writes the recipes and
  the blobs left (patches, corrections, new files) as one zstd stream. Recipes that hold a
  secret (`Keyed`) are not options without `--keys`; an object with no other is sent whole.
- **A at the receiver.** The bundle's recipes name A's inner objects. Those are had by recipes
  in the bundle that unpack A: `splice@1` ranges, inverted from a `Layout` op's segments, and
  `inflate@1`, from an op's `Unbuild`. The receiver needs A's bytes and the ops, not the
  analyzers. `inflate@1`'s index is made on import, not sent.
- **Deltas either way.** Pack may have made A's file the delta and B's the base. Export then
  diffs B's against A's afresh. It looks for no other pairs: that is pack's work. A delta whose
  base serves nothing else in the bundle is sent whole where that is smaller.
- **Import** (`import BUNDLE`, unbundle.go): adds what a store holding A lacks, storing each
  recipe once it has built its target. `unbundle` does the same in a scratch store, unproven,
  and checks the files built. Ops are frozen, so B comes out byte-exact on any receiver with
  them.

Against a binary patcher (bsdiff, xdelta, `zstd --patch-from`) over the packages as files,
the difference is taken inside every container the analyzers open: a member changed inside
a gzip inside a tar is its plain text's delta, not the recompressed stream's, which a binary
patcher sees as noise from the first changed byte. Google's archive-patcher (zip) and
Courgette (executables) do this for one format each; here it is recursive, for every format
decomposed. Anchors choosing bases across the whole of A, not only the same path, make the
bundle smaller still.

Measured: two .tgz of an 11,975-file source tree, 32 MB each, every 50th file edited in the
second: 1.36 MB from first to second, 1.35 MB back, against 29.7 MB by `zstd -19 --patch-from`;
rebuilt in 5 s.

To do: a trial's releases, against xdelta too.

## Library shape (Go)

```
reassemble/            Hash, Recipe, Op, Analyzer, Registry, Archive
reassemble/store/fs    filesystem Store; Store is an interface so S3 etc. can follow
reassemble/ops/...     built-in ops, one package each; one file per frozen version
reassemble/analyze/... built-in analyzers
reassemble/optest      golden-fixture harness, exported for consumers' own ops
reassemble/cli         the CLI as a function, so a consumer's binary is five lines
cmd/reassemble         cli.Main(reassemble.DefaultRegistry())
```

```go
type OpID struct{ Name string; Version int }  // "splice@1"

type Op interface {
	ID() OpID
	Estimate() Speed // initial throughput and startup latency, until real builds are measured
	// Check rejects params and input sizes this version cannot build, without building.
	Check(params json.RawMessage, inputs []InputInfo, size int64) error
	Build(ctx context.Context, env Env, params json.RawMessage, inputs []Input, w io.Writer) error
}

// Ranged is an op that can serve a byte range itself, without building the
// output before it. Implemented by splice@1 and blockmap@1 (through
// CopySegmentsRange); other ops fall back to building the whole object,
// discarding the prefix and stopping once the range is through.
type Ranged interface {
	// BuildRange writes exactly n bytes — bytes [off, off+n) of the output — to w.
	BuildRange(ctx context.Context, env Env, params json.RawMessage, inputs []Input,
		size, off, n int64, w io.Writer) error
}

type Input interface {
	Size() int64
	Open() (io.ReadCloser, error)  // sequential
	OpenRange(off, n int64) (io.ReadCloser, error) // clamps at the input's end; empty at or past it; negative bounds error
	ReaderAt() (io.ReaderAt, error) // random; materializes a virtual input once
	Stored() bool                   // whether ReaderAt is cheap
}

type Env interface {
	CreateTemp() (TempFile, error) // scratch space from the store
}

type Analyzer interface {
	ID() OpID // provenance only
	Sniff(head []byte, size int64, hint Hint) bool
	Analyze(ctx context.Context, obj Object, emit Emitter) (*Proposal, error)
}

type Emitter interface {
	// Child ingests r as a new object and returns the input that refers to it.
	Child(r io.Reader, size int64, hint Hint) (InputRef, error)
	Data(b []byte) InputRef // inline; Child is used past 4 KiB
	// Known returns stored objects with this digest (an alias, or the identity hash), so an
	// analyzer whose container lists member digests can reference them without
	// extracting. A declared digest is only a lookup key; a short one's match a candidate.
	Known(d Digest) ([]InputRef, error)
}

type Registry struct{ /* … */ }
func (r *Registry) RegisterOp(Op) error             // duplicate ID is an error
func (r *Registry) RegisterAnalyzer(Analyzer, priority int) error
func DefaultRegistry() *Registry                    // every built-in, every version

type Archive struct{ /* Store, Registry, secrets location, limits, cache */ }
func Open(store Store, reg *Registry, opts ...Option) (*Archive, error)
func (a *Archive) Ingest(ctx context.Context, r io.Reader, hint Hint) (Hash, error)
func (a *Archive) Open(ctx context.Context, h Hash) (io.ReadCloser, error) // verifies as it reads
func (a *Archive) OpenRange(ctx context.Context, h Hash, off, n int64) (io.ReadCloser, error) // bytes [off, off+n); clamps n at the object's end
func (a *Archive) Rescan(ctx context.Context, opts RescanOptions) (RescanReport, error)
func (a *Archive) Lookup(ctx context.Context, d Digest) ([]Hash, error) // by any alias kind or the identity hash
func (a *Archive) Aliases(ctx context.Context) (AliasReport, error)     // take the alias kinds objects lack
func (a *Archive) Verify(ctx context.Context, h Hash) error
func (a *Archive) Unbuildable(ctx context.Context) (UnbuildableReport, error) // objects nothing stored builds, and the refs that reach one
func (a *Archive) Pack(ctx context.Context, opts PackOptions) (PackReport, error)
func (a *Archive) GC(ctx context.Context) (GCReport, error)
```

Consumers extend by registering ops and analyzers on a registry before opening the archive.
A consumer's own CLI binary is:

```go
func main() {
	reg := builtin.Registry()
	if err := vendorpkg.Register(reg); err != nil {
		log.Fatal(err)
	}
	cli.Main(reg, cli.WithName("mytool"))
}
```

`scripts/build-cli.sh` writes that main for packages that export `Register`, and builds it: the
native libraries are in no commit, so `go install` cannot.

An exec-plugin protocol (ops as separate processes) is left out: it would make
determinism depend on whatever binary is on the path.

## CLI

All commands take `--store DIR` (or `REASSEMBLE_STORE`). A HASH argument is `KIND:HEX` for
any alias kind, `id:`, `blake3:` or `sha256:` for the identity hash of a store of that
hash, or bare hex recognized by length (64: the identity hash; 40: SHA-1; 32: MD5; 128:
SHA-512); `@SIZE` after it matches only objects of that size. One that matches several
objects is an error listing them.

```
reassemble init [--hash H] [--aliases K]  create a store naming objects by H (blake3)
reassemble ingest [--ref NAME] FILE...    store and decompose; prints each hash; --aliases: the
                                          alias step on what it stores, on idle cores
reassemble aliases [--kinds K]            take the alias kinds objects lack
reassemble lookup DIGEST...               every object with a digest
reassemble get HASH|REF [-o OUT]          rebuild, verified; stdout by default
reassemble ls HASH|REF                    the recipe tree: op, size, entry paths, shared-with counts
reassemble recipe HASH                    print the recipes for a hash, canonical JSON
reassemble find HASH|FILE                 objects with that digest (FILE: hashed first), and
                                          every ref and path they appear under (found by
                                          walking each ref's recipe tree)
reassemble reindex                        rebuild index/ from recipes and blobs
reassemble ref [NAME [HASH]]              list, show or set named roots
reassemble ref --delete NAME | --history  delete one; every ref moved or deleted, and from what
reassemble rescan [--analyzer NAME]       decompose stored blobs with current analyzers
reassemble verify [HASH|REF... | --all]   rebuild and check every reachable object
reassemble pack                           delta similar blobs against each other
reassemble gc [--dry-run]
reassemble trash [--retention D]          what was deleted and can be restored; how long it is kept
reassemble restore OBJECT... | --since T | --missing
                                          undo deletions; put back files an older store.db lacks
reassemble purge [--older-than D] [--rebuild] [--dry-run]
                                          destroy what is past the retention, or older than D, once proven unneeded
reassemble cache [ls | warm OBJECT... | pin [--whole] OBJECT... | unpin OBJECT...]
                                          what copies are kept and why; pins and warming
reassemble stats                          logical vs stored bytes, by op and by ref
reassemble ops                            registered ops and analyzers, with versions
reassemble doctor                         objects that cannot be built with this registry
reassemble debug blockmap ...             today's map/build commands, for experiments
```

## Compatibility enforcement

Five mechanisms, all in `go test`:

1. **Golden fixtures per op version.** `testdata/ops/<name>/<N>/<case>/` holds
   `recipe.json`, its input files, and `want.sha256`. A test builds every case with the
   registered op and compares hashes. Each version needs cases covering every param value
   class (each zlib level and strategy, each AES mode, zero-length inputs, partial blocks).
2. **`ops.lock`**, committed: one line per released `op@N` and per fixture file, with that
   file's SHA-256. The test fails if a locked op is not registered, if any fixture file's
   hash differs from the lock (fixtures are append-only), or if a registered op has no
   lock entry (an op cannot ship without fixtures). `go test -args -lock` appends new
   entries and refuses to change existing ones.
3. **Historical stores.** Each release adds `testdata/stores/vX.Y.Z/`: a small store
   written by that release from a fixed corpus, with its refs' expected hashes. Every later
   release must open and rebuild all of them. This covers the recipe envelope, the store
   layout and canonical encoding, not just op behaviour.
4. **Round-trip fuzzing** of every analyzer with every op: for each fuzzed or corpus input,
   ingest then rebuild must give the same hash. This tests analyzers against the current
   ops; fixtures (1) test ops against the past.
5. **Effectiveness regression**: for a small corpus of real samples, the expected op tree
   and stored-byte count are checked in, so a change that silently stops decomposing a
   format fails, even though it would not corrupt anything.

`optest.Golden(t, op, dir)` and `optest.Lock(t, reg, lockfile)` are exported so consumers
hold their own ops to the same rules.

## Phases

1. **Core** (built): hash and recipe types with canonical encoding, filesystem store,
   registry, resolver with streaming build and verification, `splice@1`, `blockmap@1`
   (from today's `BlockMap`), a zstd delta op in-process (since removed), `optest` and `ops.lock`. CLI
   `init`, `ingest`, `get`, `verify`, `recipe`, `ref`, `ops`. Analyzers: tar, cpio, zip
   (every member kept in its stored form). Where the build differs from this plan:
   - The default registry is `builtin.Registry()`, not `reassemble.DefaultRegistry()`:
     the root package defines `Op`, so it cannot import the ops.
   - `Op.Build` is also given the target's size: `blockmap@1` needs it to pad the end.
   - `Emitter.Raw` stores bytes without analyzing them, for container residue.
   - Analysis records only the pack direction. Unpack recipes (`inflate@1`, and
     `splice@1` slices of a container kept whole) come with phase 2 and the storage choice.
   - A build that fails verification is an error; it does not yet fall back to the next
     cheapest option, which needs the bytes materialized first.
   - Blobs were stored raw; phase 2 compresses them at rest in a seekable format.
2. **Compression** (deflate built): `inflate@1`, `preflate@1` (preflate-rs through cgo),
   the gzip and deflate analyzers, blobs compressed at rest in zstd's seekable format,
   and `rescan`. Then bzip2 and xz/lzma, by parameter search against pinned encoders.
   Where the build differs from this plan:
   - Every deflate stream is decomposed at ingest when its corrections are under a quarter
     of the stream, rather than kept packed until its contents are shared. Keeping it
     packed needs the storage planner (phase 7) to know about sharing that has not
     arrived yet. The unpack direction is derivable from each `preflate@1` recipe
     (`inflate@1` of the stream), so the planner can flip it later without re-analysis.
   - Rescan targets blobs and, since, decomposed objects whose recipe came from an older
     version of an analyzer now registered newer: it builds the object from what it has and
     offers it to those newer versions.
3. **Deltas** (same-path search built): same-path base search in `pack`, sketches.
   Content-agnostic, and it pays off on every leaf the later phases expose. Built: a path
   index (the `paths` table, keyed by `PathKey`, which turns any directory with a digit into
   `#` and runs of digits in file names into `#`), and `pack` for blobs stored whole, which
   goes oldest first so the newest release stays whole (ingest makes no deltas: they
   contended with its own work). Content sketches: pack signs each blob once, and finds
   bases beyond the same path through a band index, so a renamed file finds its earlier
   release. Three portable-ruby releases (38 MB of tar.gz) went from 29 MB
   stored to 14.8 MB; releases 2 and 3 add 1.2 MB and 0.7 MB. Not built yet:
   deltas of decomposed objects (whole uncompressed containers), and re-deltaing to better
   bases.
4. **Filesystems and disk images** (ext4 built): ext4, read in process with
   [go-ext4](https://github.com/W-Floyd/go-ext4) (extent and indirect block maps, sparse
   files, multi-group and hash-tree directories). Each regular file is a child, read
   through its block runs; the runs give `blockmap@1` exactly, replacing `blockmap.Map`'s
   block hashing. Where the build differs from this plan:
   - No delta: every non-zero block no file claims goes into one metadata child (hint
     kind `ext4-metadata`, path `<image>#ext4-metadata`, so same-path deltas find the
     previous release's), mapped by runs like the files. A file's last block whose slack
     is not zero stays metadata, since `blockmap@1` zero-pads.
   FAT and exFAT are built the same way, in blocks of a sector, read by
   [go-fat](https://github.com/W-Floyd/go-fat) and [go-exfat](https://github.com/W-Floyd/go-exfat).
   Free clusters are not zeros on volumes that were used, so their metadata may be most of it.
   Images of whole disks with an MBR or a GPT, read by
   [go-parttable](https://github.com/W-Floyd/go-parttable), are built (`mbr@1`, `gpt@1`), and
   update files that are a disk's partitions, apart, and the program that writes them
   (`mbrpack@2`): the disk is put back for `mbr@1`, and the header, if its passwords are given,
   decrypted (`aerithhdr@1`). Not yet: ISO 9660, qcow2, JFFS2.
   Windows CE ROM images are built too (`cerom@1`; `cerom-scan@1` finds them in an image, and
   `imxboot@1` the bootloader before them): `celzx@1` compresses as their encoder does, by
   [go-lzx](https://github.com/W-Floyd/go-lzx), with nothing to record (`spike/cerom`).
   Android sparse images are built: a splice of the raw image and the chunk headers. A part
   of a split image gives its span alone, so the files in it are not found until
   all are joined (Joins). Android super images are built (`super@1`): a splice of the
   logical partitions, and the rest. EROFS, which newer ones hold,
   is read too (`lz4blocks@1`): the LZ4 functions that fill a given size, as mkfs.erofs calls
   them, give each of the 5,153 blocks of two real partitions, and all that mkfs.erofs 1.5 and
   1.8.6 make. They look past what they take: 95% of the blocks come out the same without
   that, and the rest with up to 256 bytes more, so each run says how many.
   The hash tree and error correction (FEC) that dm-verity has after such an image do not
   compress, and were most of what was left of one: 60 of 78 MB for a 3.8 GB partition.
   `verity@1` computes both in one pass over the image, holding only them. Any range of the FEC
   needs the whole image, so range reads keep both in the range cache.
   UBI images are built: a splice of the volumes. So is UBIFS (`lzoblocks@2`): each file's
   4 KiB blocks compressed again by LZO1X-999, level 8 in the three images seen first, to the
   same bytes for all 20,612. The files come from a scan for the latest nodes, not the index.
   An image written to since has blocks of its kernels' LZO too, so the recipe lists the
   compressors and each block names one: found by trying all go-lzo has on 64 of the blocks
   none gives yet, and again on what the best leaves. Tried only on images made for it, none
   a kernel wrote. zlib and zstd blocks, and the few that kernels up to 3.8
   packed with a table left by another block, stay in the metadata child too: ops for those
   would only save space.
   squashfs 4.0 images of zlib blocks are built (`zlibblocks@1`): one op, not a splice of a
   `zlib@1` object for each block, whose plain text would be an object too. A block of many
   files' ends is a run of as many sources. The pinned zlib gives every block of the four
   images seen first; only their tables, 0.7 MB each, are left. One such image takes more
   than it did (498 MB for 480): zstd does no better on the files than zlib -9 on the blocks.
   The gain is what images share: the four, 1.92 GB, take 1.00 GB, and 0.47 GB packed, where
   kept whole they pack to 0.68 GB. Those of zstd are built too (`zstdblocks@1`):
   the image names the level, and the release is found by trying each on 32 blocks. zstd 1.5.7
   at 19 gives all 2,085 of a 199 MB image, which takes some 18 s on 16 cores to find. Reading
   images and finding their encoder is go-squashfs. Not yet: xz, lzo and lz4 blocks, versions
   before 4.0, and strategies other than the default, whose blocks stay in the metadata child.
   `HAFZ` files are built (`zlibseq@1`): one file compressed 4 or 32 KiB at a time behind an
   index of the blocks, which is read, not scanned for, and refused if anything in it is not
   so to the last byte. The plain file is its one member. A block the pinned zlib does not
   give back has its plain text there and its stream in the residue. A 1.7 GB one of 835,798
   blocks takes 11 s to ingest on 16 cores, and its residue and index are 10 MB.
   QNX FFS3 (f3s) images are built: a splice of the files' extents and a metadata child, mostly
   free space. The format was worked out from images as they are flashed. Not yet: little-endian
   ones, and ones written to since, whose extents supersede others: these are kept whole.
   EFD update packages (version 5) are built: each partition image is a raw LZMA stream behind
   a header, and `lzma@1` is liblzma's encoder (go-lzma's, in Go) at the settings they were made with
   (BT4, nice length 64), so any LZMA1 stream ending in a marker can use it. Nothing says how
   long a stream or what follows it is: streams are found by their headers' first bytes and
   measured by decoding. LZMA has no blocks, but an encoder's state (10 KB at lc 2) and the
   dictionary before a point are all it needs to go on from there: a match finder given exactly
   the dictionary finds the same matches. So an image has an index of its encoder's states, two
   dictionaries apart (at least 16 MiB), by which the stretches between are compressed at once,
   and a range from the point before it: 128 MiB in 13 s, not 65, on a busy server. Making the
   index is a pass on one core, a few MB/s, beside the image's analysis. Not yet: that pass in
   stretches too, each from a decoder's probabilities, the encoder's price tables being what a
   decoder does not have; sections of other kinds, and `.lzma` files.
   `.xz` files are built (`xz@1`): the encoder is one of liblzma's releases and presets, or the
   file stays whole. From 16 MiB on it has an index like EFD's, 8 MiB apart: 29 MB of kernel
   headers in 2.6 s, not 5.4 s. Arm64 kernels are taken apart for those: the tar of one
   release's is a delta of 46 KB to another's, where the archive is 3.7 MB that no delta
   shrinks. A second kernel took 5.4 MB, not 9.0. The tar stays whole: its files took 18 MB,
   and 4.5 MB of rows for each release.
   Files are searched at once within `--tune xz-memory`, each on one core: six kernels took
   18 s, not the 71 s of one at a time. What a file needs is read from its headers and index
   first, as a small one may claim a dictionary of 4 GiB.
   Not yet: ranges of an `.xz` file by its index, and 7-Zip's encoders.
   `.zst` files are built (`zstd@1`): the encoder is one of zstd's releases from 1.3.8 on, and
   its level, or the file stays whole. How it was called decides bytes too: whether the size was
   known, whether it came in pieces, and whether there were workers, which the program has
   unless told otherwise. A package of 2 MB at level 20 took 4 s to find, 68 MB of a tar at
   19 took 30 s and 8 s to rebuild, within `--tune zstd-memory`.
   zstd's jobs need only the plain text before them, so a file of several is a `zstd@2`, which has
   how long each job's output is and builds a range from those it is in: 64 KiB of 209 MB at level
   19 took 8 s of one core, all of it 71 s. Jobs with `--long` depend on those before, and a frame
   made without jobs (`--single-thread`, or under one job's size) is one part.
   Not yet: an encoder's state, to start within a job (32 MiB at level 19); dictionaries; and
   the zstd blocks of kernels and of EROFS and UBIFS images.
   LZ4 frames are built (`lz4@1`): the encoder is one of go-lz4's releases and levels, or the
   frame stays whole. Kernel images seen were r116's `lz4 -9 -B5 -BX`. Legacy frames
   (`lz4 -l`) are too. Not yet: linked blocks, and a legacy frame with its size after it.
   ZIPVFS databases of `ndsc` pages are built (`zipvfs@2`: `zipvfs@1` with the page
   compressor in its params). Its analyzer is `zipvfs-ndsc`, not `zipvfs` at a later version,
   which would have a rescan redo every zlib one. The 64 KiB at 1 GiB, where
   SQLite takes its locks, are never written, and ZIPVFS's offsets leave them out (observed, in
   files of 4 KiB and of 64 KiB pages; SQLite itself skips one page): the recipe says where they are (`lock`), and all else is laid out as if they were not there. A database split into parts is joined first
   ([Ingest and rescan](#ingest-and-rescan)).
5. **Embedded image containers** (the first use): uImage and signed boot images (built), Android OTA `payload.bin`,
   Intel HEX and S-record; `aes-cbc@1` with keys from the secrets location (built),
   and `zipcrypto@1` for zip members under the traditional cipher (built). Not yet:
   WinZip AES members (method 99). Flattened device trees are built (`dtb@1`) to be read and
   compared as source, not to save space: pack leaves 73 of them, 12.7 MB, at 0.22 MB as they
   are. A FIT image is one too, whose properties are files: it is kept whole.
   Update files of tagged records are built (`tagrec@1`, a splice): files cut into 1 MiB
   records are whole again, and images of one name, for variants of a device, are numbered.
6. **Archives and packages**: zip-based formats (jar, apk, docx and the like, which need
   only the zip analyzer), ar, deb, rpm, 7z, OCI and Docker image layers.
7. **Lifecycle** (`rescan`, `gc` built): `rescan`, `gc`, `stats`, `doctor`, `ls`; measured
   op costs, the cache with its value-based eviction and disk watermarks, pins, and the
   exchange rate at ingest. Where the build differs from this plan:
   - `gc` removes what no ref reaches through any recipe, not what the cheapest resolution
     of each ref leaves unused: a reached blob that a recipe could replace is kept, since
     deleting it needs a verified rebuild (as `pack` does) and may be wanted kept.
   - Refs are the only roots, so `ingest` requires `-ref NAME`, or `-no-ref` to store an
     object gc may collect.
   - `gc -prune-recipes` drops recipes a cheaper, no-wider one dominates, before sweeping.
8. **Range reads** (`Archive.OpenRange`, see below): `OpenRange`, the `Ranged` op
   interface and its `limitWriter` guard, and `Ranged` for `splice@1`,
   `blockmap@1` (through `CopySegmentsRange`), `preflate@1` (through its frame index) and
   `rankflate@1` (through its chunk index) are built, as is range verification. Not built: `BuildRange` for zipvfs and sqliteblob,
   caches.

### Range reads

`Archive.OpenRange(ctx, h, off, n)` serves bytes `[off, off+n)` of an object. It
clamps at the object's end: negative bounds are an error, an `off` at or past the
size is an empty reader, and `n` becomes `min(n, size-off)`. A stored blob or a
held object is served from storage with no build at all. Otherwise:

- An op implementing `Ranged` serves the range itself: `BuildRange` writes
exactly `n` bytes to `w`. The archive wraps `w` in a `limitWriter` that refuses
to forward past the range's `n` bytes (so a byte outside the range cannot reach
the caller even momentarily), counts every byte offered and every byte accepted
by the writer downstream, flags an over-write, and remembers the first
downstream write error. A write error, a short write, an over-write, or an op
that swallows the refusal is an error; the caller receives exactly the range
bytes or an error, never a silent partial result.
- Any other op falls back: build the whole object, discard the prefix, and cancel
the build once the range has gone through. When the range arrived whole, the
cancelled build is the op being stopped, not a failure, and is not returned.

What a range serves is checked against the object's range table: one leaf per 256 KiB group
of its bytes (`internal/chunktree`), 32 bytes a group. In a BLAKE3 store a leaf is the group's
chaining value in the object's BLAKE3 tree, so the table's root is the identity hash itself:
a range is checked against the object's name, as a whole build is, and a wrong table, a
corrupt or swapped blob, or an op's wrong range all fail it. (This is Bao's verified
streaming with chunk groups, kept as a flat table of leaves rather than Bao's pre-order
tree: half the size, and checked by rebuilding the root, 160k compressions for 40 GB.) A
SHA-256 store has no tree to tie a table to its hash, so its leaves are plain SHA-256s,
trusted as the store records them: they defend against blob corruption, not a tampered store.

`OpenRange` builds the range out to whole groups and checks each before serving any of its
bytes, from the buffer it checked, so it costs up to two groups more than it serves. The last
group waits for the build to end, so an op that breaks its contract past the range is
reported. An object of one group has no table: it is built whole and checked against its
identity hash. Ops' own reads of their inputs' ranges are not checked: the output's check
covers what they read.

The table is taken as the bytes are first hashed: the identity hasher is chunktree's, which
for BLAKE3 derives the identity hash from the leaves, so the table costs no second pass (one
M4 core: 3.0 GB/s, against zeebo/blake3's 2.2; across cores, 26 GB/s). Every digest an
archive takes of an object records its table (`store.AddChunkTable`), and Verify does too, so
objects stored before tables were get them by a verify; failing that, the first range of an
object without one builds it whole once, checked, to take it. Forget drops it with the object.

`BuildRange` is an op's word: the archive checks its byte count and stream errors as it
writes, and the range table checks its bytes. A range ending in the object's final byte
needs no finish step: a deflate stream's last block pads itself to a byte, so the last
frame's last feed completes it. A frame owns the bytes whose last bit it emits (an unaligned
boundary byte is owned by the later frame, which completes it), and no byte holds more than
one frame start: a block takes at least 10 bits.

`preflate@1`'s third input is the stream's frame index: per frame, its
starts in the plain text, the corrections and the stream (byte and bit), and the boundary
byte. A range rebuilds the frames that own it, the first resumed from the 32 KiB of plain
text before it and the first frame's record (for the parameters). That resume is exact only
for position-determined streams, whose hash chain does not depend on how the text before
was split into tokens; the index records whether a stream is one. zlib -6 and -9 streams
are; zlib -1's and Go's unflushed level 6 are not, and their ranges rebuild from the start,
still only through the last frame needed.

`rankflate@1` (go-rankflate, pure Go) takes a deflate stream of `rankflate-from` (64 MiB)
or more first, preflate the rest and any it fails. One of 4 KiB or more that preflate refuses,
whatever the reason, goes to rankflate after all. Its corrections may pass a quarter of it: the
last part of a split image, under 64 MiB, kept its 31 others from being joined, and took 2 KB of
side information. Or it finds no chain length that fits: 1.3 GB of streams in one store were
whole, and rankflate took all 90 of them tried (`spike/approx`).
Inputs are plain text, side information and
a chunk index. Every chunk (about 1 MiB of plain text, cut at a block boundary) rebuilds
from the 32 KiB before it, whatever the compressor, so every range resumes mid-stream.

A stream's fitted parameters are offered to its archive's other members as soon as they are
known, and withdrawn if they then prove too costly for it. A stream too costly with another's
is analyzed once more with its own. go-rankflate gains models of encoders (7-Zip's in dd942cc,
libdeflate's levels 10 to 12 in c725a19)
within `rankflate@1`: a refused stream is offered again by the next `rescan`, one stored with
an approximate model by `rescan --redo deflate --redo-op rankflate@1 --redo-min-side 1`. There
is no way back: a build without the model cannot rebuild what is stored with it, nor import or
unbundle it, and fails with "malformed side information".

A whole build of a layout (`CopySegments`) reads each input that is itself built as one stream,
less the gaps no segment wants: a delta window of 47 ranges, 4.8 MB in all, streamed 2 GB
through every level below. If what is wanted is at most half the input, each run of it is a
range of its own, runs being merged over gaps up to `--tune skip-gap` (1 MiB) in what is laid
out from blobs and delta chunks, `skip-gap-op` (16 MiB) within what another op builds, whose
ranges cost tens of ms to start on one core, and any gap within what has no ranges, or takes
seconds to start one (`lzma@1`). An input smaller than its gap raises none, as no gap that long
fits in it. Four levels of chunked deltas of 512 MiB, one with windows of 32 ranges, built in
0.6-1.0 s instead of 3.1-3.9, in memory.

### Observability and steering

The archive reports progress on every task, and controls when background work
runs. Two priorities and two stops:

- Builds and diffs report progress as bytes flow. A compute-bound diff with no
bytes flowing (hdiffpatch) reports positions searched from its match loop.
- Work is foreground (ingest, verify, get) or background (pack, compact,
aliases, rescan), and one scheduler holds the CPU slots and memory, foreground
first. Pause and resume apply to background work only, with a graceful stop (at
the next safe point, keeping what is done) and a hard one (abandoning work in
flight, leaving the store as the last commit left it).
- An ingest holds its store transaction for a whole file; the store is to
allow a long ingest to commit at safe points and let background batches run
between them.
- `reassemble serve` is one archive taking ingest, pack and compact requests
from other processes, with status and pause/resume.

## Lessons from go-unbrick

[go-unbrick](https://github.com/W-Floyd/go-unbrick), by the same author, carves archives without rebuilding it.
Its history shows what the analyzers here will hit:

- **Never buffer a whole stream-only member.** Holding an 11 GiB ext4 from a zip in memory
  peaked at 36 GiB. Its `internal/inflate` and `internal/deflseek` read a deflate stream
  at random from checkpoints (a bit offset and a 32 KiB window every 4 MiB), using under
  1 GiB. Copy them (they need only the standard library) for random reads of `inflate@1`
  output, such as an ext4 image's files read through `blockmap@1`, and keep the checkpoints
  in `cache/`, keyed by the stream's hash. `preflate@1` and the deflate analyzer stream
  in frames of `ChunkPlain` (64 MiB) of plain text, through preflate-rs's chunked API.
- **An opaque result is not a final one.** go-unbrick recorded images its old ext4 reader
  could not open as complete leaves, and nothing retried them until a version bump.
  The `analyzed` table records "tried by analyzer@N, left opaque" as its own state, so
  `rescan` reaches it, and keys it by the hint too: the same bytes can be a deflate stream
  under one container and nothing under another.
- **Versions live beside the code.** Versions registered by the CLI read as 0 to embedders,
  so caches were never re-keyed. Here they are on the `Analyzer` and `Op` interfaces.
- **Host tools are not byte-safe.** pbzip2 reading a pipe with trailing bytes dropped output
  silently. Ops never shell out; analyzers may, since their output is verified.
- **Declared sizes lie.** Zip, sparse and vendor headers' sizes were trusted and allocated.
  Every analyzer and op gets an output budget and a deadline, and checks lengths as it goes.
- **Formats that need care:** Android sparse chunks overlay rather than concatenate;
  super partitions are extent lists (`splice@1` with zero segments); Odin `.tar.md5`
  appends an md5 line after the tar (the residue covers it); Telechips BL1 is a header
  plus a body that a table lists separately; encrypted zip members must not be inflated.
- **go-ext4 shares one seek position** between readers, so the ext4 analyzer reads one
  file at a time.
- **Globals block embedding.** go-unbrick's expanders and hooks are package globals, so two
  configurations cannot run in one process. Registries and secrets here belong to an
  `Archive`.
- **Formats to port, in the order go-unbrick expands them:** zip, tar, cpio, gzip, bzip2,
  lz4, OTA payload, Android sparse, super/lp, FAT, ext4, erofs, boot images, dtbo, UBI and
  UBIFS, then vendor containers. Its `internal/sparse`, `lp`, `payload`, `filetype` and
  `blankflash/singleimage.go` need only the standard library or small dependencies and
  can be copied.

## Open questions

- **Deltas over 2 GiB.** `hdiffpatch@1` builds any size, but pack's in-memory diff needs
  about 6× the base in memory (10× past 2 GiB). Options: HDiffPatch's stream diff (`-s`,
  about 35 MB, patches about twice the size) for pairs over the budget, or split the image
  into `splice` pieces each with its own patch.
- **Images whose free space is not zeroed.** Leftover data has no file to come from, so it
  lands in the delta. Measure how often real images have it before designing for it.
- **Delta direction.** Forward (each release a delta of the last) is simplest at ingest
  but makes the newest release the most expensive to build. Reverse (newest whole, older
  ones re-delta'd against it by `pack`) favours the usual read, at the cost of rewriting
  recipes as releases arrive. Built: reverse, in `pack`; forward only with `ingest -deltas`.
- **Anchor choice.** The greedy pass is a heuristic. Measure it against a few real
  release series before trusting it, and check whether `pack` re-anchoring churns as
  releases arrive.
- **The exchange rate's default.** 1 MB per second per expected read is a guess. Measure
  it against real archives' read patterns, and against how much space the store has.
- **casync.** Whether casync's `.caibx` (via desync) should be the format for the layout
  layers, or an import/export format.
- **Recipe encoding.** JSON is easy to inspect and diff; CBOR would be smaller for
  20,000-member archives. Starting with JSON; the `reassemble` version field leaves room
  to add CBOR as format 2.
