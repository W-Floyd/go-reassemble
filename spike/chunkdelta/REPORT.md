# Chunked deltas

Can pack store a delta-stored object so that a range of it builds without the whole base and
the whole patch? Cut the target into chunks, diff each against part of the base, and record
the object as a `splice@1` of `hdiffpatch@1` chunk deltas, each over a `splice@1` of the base
ranges it was diffed against: every op Ranged, no new op, no format change.

Pairs (2026-12-18): Go 1.27.3 -> 1.27.4 on darwin/arm64, `bin/go` (16 MB), `compile` (27 MB),
a tar of `src/` (141 MB, files sorted); and two synthetic pairs, `compile` and the tar with a
4 MiB block moved from a fifth of the way in to four fifths and a byte changed every 256 KiB
(`-move`), for content that moved far. Delta sizes, 1 MiB / 4 MiB chunks:

| | whole | window ±1 | matched | anchored |
|---|---|---|---|---|
| go | 0.95 MB | 0.98 / 0.97 | 2.69 / 3.72 | 0.98 / 0.97 |
| compile | 0.74 MB | 0.74 / 0.75 | 3.02 / 3.59 | 0.74 / 0.75 |
| src tar | 0.25 MB | 0.29 / 0.26 | 0.29 / 0.26 | 0.29 / 0.26 |
| compile, moved | 0.00 MB | 5.06 / 1.02 | 0.00 / 0.00 | 0.00 / 0.00 |
| src tar, moved | 0.00 MB | 19.86 / 1.06 | 0.01 / 0.00 | 0.01 / 0.00 |

- **window ±1**: the base around the chunk's position, scaled by the sizes. Fails content
  that moved.
- **matched**: the base regions whose 1 KiB blocks (rolling buzhash over every target offset)
  recur in the chunk, joined. Finds moved content, but few blocks of a binary recur exactly
  (shifted addresses touch most), so its regions are too small for hdiffpatch's approximate
  matches: 3-4x larger on binaries.
- **anchored**: matches only place the window: ±1 chunk where the most matches say the chunk
  sits (their commonest shift), plus regions of matches elsewhere. Best of both.

Diffed in parallel (a chunk a thread), chunks take 0.04-0.36 s against 0.35-0.66 s for the
whole delta, plus 0.03-0.33 s of matching; peak memory grows with the chunks diffed at once
(+180-650 MB over the inputs here; one at a time +25-75 MB, whatever the pair's size, which
would let pack take pairs over its budget). Diffing every chunk against the whole base
re-indexes it each time: 16 s and +9.5 GB on the tar. A range read builds its chunks from about
3 MB of base for a 1 MiB chunk, 11 MB for 4 MiB, rather than the whole base.

**content-defined** (the alternative: an analyzer cutting each object at FastCDC boundaries,
pack then deltaing chunk against chunk, each against the one base chunk holding most of its
matches): 1 MiB / 4 MiB average.

| | whole | anchored | content-defined |
|---|---|---|---|
| go | 0.95 MB | 0.98 / 0.97 | 2.74 / 1.38 |
| compile | 0.74 MB | 0.74 / 0.75 | 1.72 / 2.62 |
| src tar | 0.25 MB | 0.29 / 0.26 | 0.44 / 0.34 |
| compile, moved | 0.00 MB | 0.00 / 0.00 | 0.30 / 1.17 |
| src tar, moved | 0.00 MB | 0.01 / 0.00 | 0.92 / 0.62 |

A chunk's content near its edges lies in the neighbouring base chunks, which a delta against
one chunk cannot see: 40-270% larger. Its gain, chunks identical across releases stored once,
hardly showed: none in the binaries (changes run through them), 5 of 110 in the tar. Against
a base chunk and its neighbours it would come back towards anchored, a window again.

**anchors**: anchored, its matches found as a store would index them, without reading the
base: content-defined anchors (a gear hash's top 13 bits zero, at least 256 bytes apart,
about one per 9 KB), each keyed by the xxhash of the 256 bytes from it, recorded per object as
(key, object, offset), 16 bytes. Delta sizes are anchored's to the hundredth of a MB on every
pair; the table is 0.17% of the data (0.24 MB for the 141 MB tar, ~70 MB for a 40 GB
release); anchoring both sides runs at ~1 GB/s (0.16 s for the tar pair). Fewer chunks fall
back with no match than with 1 KiB blocks (the go binary: 1 against 3): 32-41% of a binary's
anchors survive a release, enough to agree on a shift. The base need not be the pair's: any
object whose anchors a target's match places its window.

**Approximate keys** (`-keys`): keying an anchor by the minhash of its span (the least hash
of its w-byte windows) rather than its exact hash keeps it through a few changed bytes, such
as shifted addresses. Share of target anchors the base holds:

| | exact | minhash, 8-byte windows | 16 | 32 |
|---|---|---|---|---|
| go 1.27.3 -> 1.27.4 | 28.9% | 42.0% | 37.8% | 34.1% |
| compile | 43.3% | 56.5% | 52.2% | 49.1% |
| link | 45.2% | 62.7% | 58.6% | 56.7% |
| src tar | 98.2% | 99.0% | 99.4% | 99.3% |
| go 1.26.11 -> 1.27.4 | 8.9% | 18.3% | 15.0% | 11.9% |
| go -> compile (other programs, sharing Go's runtime) | 3.6% | 9.6% | 5.8% | 5.2% |

8-byte windows recover the most, and match more between different programs (short windows
recur by chance: padding, common instructions); 16 keeps most of the gain. What neither key
recovers is an anchor whose point moved: a change in the 64 bytes before it, which the gear
hash covers, shifts or drops the point itself.

**Points that survive edits** (`-keys`, all with the 16-byte minhash key): the gear hash
picking points covers the 64 bytes before each, so a change there moves or drops the point.
A 16-byte gear window (shifting 4 bits a byte) helps some; winnowing (the least hash of
16-byte spans in each 16 KiB window, leftmost of ties, 256 bytes apart at least) moves a point
only if a change touches its own span or makes a lesser one:

| | gear 64 B | gear 16 B | winnow 16 B / 16 KiB |
|---|---|---|---|
| go 1.27.3 -> 1.27.4 | 37.8% | 47.4% | 53.5% |
| compile | 52.2% | 58.4% | 58.7% |
| link | 58.6% | 68.7% | 73.4% |
| go 1.26.11 -> 1.27.4 | 15.0% | 18.3% | 26.7% |
| go -> compile | 5.8% | 9.6% | 6.9% |
| src tar | 99.4% | 98.6% | 99.5% |

Winnowing at about one point per 8 KB on binaries, one per 5 KB on text (it also guarantees a
point in content shared over its window). Here it hashes every 16-byte span with xxhash,
~65 MB/s; a rolling hash over the spans would bring it to the gear hash's ~1 GB/s.

Open: pairs from the trial, whose sqliteblob content moves far; content-defined chunk
boundaries (FastCDC), so chunks line up across releases; pack bounding the chunks diffed at
once by memory.
