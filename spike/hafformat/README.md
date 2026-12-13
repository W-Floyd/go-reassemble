# hafformat: are the vendor haf* map files worth an analyzer?

Spike. Question: would decomposing the vendor navigation map files (`.hafp`,
`.haftpt`, `.hafaip`, `.hafmma`, `.hafls`, `.haftlt`, `.hafr`) into records, so unchanged
records dedupe across releases, store less than today's HDiffPatch delta of the older
release against the newer?

**No.** Byte-identical records across releases are rare: a change of one record renumbers
references and shifts offsets in most others, so almost every record differs by a few
bytes. A delta absorbs that; content addressing cannot. A decomposition would store
1.4–1.8x what pack stores today on every pair measured, even granting it free indexes and
whole-file compression ratios per record. Nothing inside is compressed or encrypted with a
standard codec, so there is no recompression win either.

## Data

Pairs are the same path in release A (base, older) and release B (target, newer).

| pair | file | base | target |
|---|---|---|---|
| hafls | VIT_NA.hafls | 25,150,018 | 24,953,338 |
| haftlt | VIT_NA.haftlt | 115,225,612 | 116,614,076 |
| sign | VIT_NA_SIGN.hafaip | 42,890,740 | 44,344,712 |
| symbol | VIT_NA_SYMBOL_48.hafmma | 47,027,498 | 46,699,822 |
| hafp07 | VIT_NA.hafp07 | 709,154,228 | 939,862,972 |
| hafp05 | VIT_NA.hafp05 | 2,065,022,068 | 2,077,760,564 |

## 1. Layout

- Text-headed files (`.hafls`, `.haftlt`, `.hafaip`, `.hafmma`) start
  `FORMAT_VERSION_xx.yy.zz` and `DATA_VERSION_yyyy.mm.dd.nn` (at 0x20 or 0x40, ASCII;
  some `.hafmma` UTF-16). Binary header words follow at 0x40 or 0x80. `.hafls` and
  `.hafaip` carry the same four words `0xfc4f2d00 0x0022ca40 0xff0e4d00 0x01f78a40`, a
  bounding box, and a per-release checksum-like word.
- `.haftlt`: the word at 0x44 is a section count (36); from 0x80, 36 entries
  `(id<<24 | size, offset/2)`, ids 1..36, offsets in 16-bit units. The sections tile
  exactly the first half of the bytes after the table (58,306,830 of 116,613,660); the
  second half, the same length, is not covered by that table. Sections hold nested
  `(offset, size)` tables (section 1: 5 sub-entries that tile it) and runs of 4-byte
  records (`40 3a 80 03`, `40 3a 00 04`, ...: a 16-bit key and a running counter).
  `hafformat tree` prints it.
- `.hafaip` (SIGN): from 0xa0000 fixed records of IDs and coordinates; between releases
  the same record reappears with an ID field one higher and neighbours swapped
  (`d403`→`d303`, `4701`↔`4000`): references renumbered by an insertion upstream.
- `.hafp` parts: no text header, no top-level index found. A tagged record stream: record
  heads like `TT 04 01 00 xx xx xx TT ...` / `TT 07 01 00 ff ff ff TT`, a type byte
  repeated as the top byte of the next word, then lists of `ff ff ff ff 00 00` (null
  references). The marker `1b 60` recurs every 2 KiB at the median (p10 494 B, p90
  10.8 KiB; 107k in the 940 MB part): records of a few KiB. Some regions are raw 3D
  meshes (u16 triangle index lists).
- Entropy per 64 KiB never reaches 7.9 bits/byte in any file (hafp07: 67% of windows
  6–7, 23% 5–6, 10% 4–5; hafp05 the same). zstd-fastest per 64 KiB: hafp 0.5–0.7 for
  ~70% of windows, 0.6–1.0% of windows ≥0.98 (meshes). This is bit-packed data, not
  compressed or encrypted streams. `.hafls` is the densest (0.7–0.9), SYMBOL_48 the
  sparsest (<0.3).

## 2. Compression inside

None found. `hafformat scan`: no zstd, xz, lz4, lzma or zip magic; the handful of
gzip/bzip2 magic hits are coincidental; of 51,401 zlib-valid headers in hafp07 (and
1.6–8.6k in each small file) none inflates 64 bytes; raw deflate at every 4 KiB decodes
≥1 KiB at 11 of 229,459 offsets (noise). No preflate-style recompression applies. Whatever
packing the vendor uses is a proprietary bit layout; decoding it would not make the bytes
any more shareable (see 3).

## 3. Cross-release sharing

Format-agnostic: FastCDC chunks of both releases; share of the target's bytes in chunks
also present in the base (`hafformat cdc`). Chunks at 4 KiB catch every identical run a
record split of few-KiB records could; 256 B is an upper bound no record split reaches.

| pair | 64 KiB | 16 KiB | 4 KiB | 1 KiB | 256 B | delta/alone today | needed to tie |
|---|---|---|---|---|---|---|---|
| hafls | 0.0% | 0.3% | 4.5% | 23.3% | 44.8% | 0.081 | 92% |
| haftlt | 12.1% | 15.8% | 17.9% | 28.7% | 47.2% | 0.150 | 85% |
| sign | 0.0% | 0.0% | 0.1% | 0.5% | 0.9% | 0.406 | 59% |
| symbol | 51.2% | 52.1% | 52.6% | | | 0.037 | 96% |

Not measured on a `.hafp` release pair: the older parts (hafp07 00cee953…, hafp05
f06fb880…) were not exported because a trial was running on the server. Pack's own log
gives today's ratios: hafp07 base as delta 31,128,867 vs alone 308,615,060 (0.101, tie at
90% shared); hafp05 83,430,737 vs 934,870,885 (0.089, tie at 91%). The hafp parts have the
same signature as the small files (dense few-byte edits, no compression), so the same
result is expected; `hafformat cdc` on those pairs is the check still open. Different
part numbers (hafp07 release B vs hafp05 release B) share 0.0% at 4 KiB.

"Needed to tie" is 1 − delta/alone: the share of the older release's bytes a
decomposition must find byte-identical just to match today, even with free indexes and
per-record compression as good as whole-file. Every pair is far short of it. Sharing
falls with chunk size because changes are dense (a renumbered ID every few hundred
bytes), not clustered in a few changed tiles.

## 4. Store size, one release pair

Today = target alone (zstd at pack's level) + base as HDiffPatch delta of target
(`hafformat delta`, pack's own code path). Decomposition = every unique 4 KiB / 64 KiB
CDC chunk of both releases compressed on its own with zstd -19, plus an index (32 B per
unique chunk, 8 B per reference). Lower bound = target alone + base alone × (1 − shared
at 4 KiB), the decomposition with perfect per-record compression and a free index.

| pair | today | decomposition 4 KiB | 64 KiB | lower bound | ratio of bound to today |
|---|---|---|---|---|---|
| hafls | 18.07 MB | 32.6 MB | 31.5 MB | 32.7 MB | 1.81 |
| haftlt | 39.94 MB | 84.1 MB | 70.2 MB | 63.0 MB | 1.58 |
| sign | 18.61 MB | 26.8 MB | 25.0 MB | 26.3 MB | 1.41 |
| symbol | 4.15 MB | 10.0 MB | 7.2 MB | 5.9 MB | 1.42 |

## 5. Recommendation

Do not build a haf* analyzer. Keep them opaque and delta them, as pack does. A tile/record
decomposition loses on every pair because releases renumber and re-offset nearly every
record; to win, an analyzer would have to decode the proprietary bit layout and rewrite
references into release-independent form (an inverse renumbering), which is a format
reimplementation with no spec, for no compression gain over HDiffPatch, which already
finds these few-byte edits.

What would help instead is pack's CPU: these pairs are where its diff time goes. That is
a delta-engine question (matching cost on 1–2 GB pairs), not an analyzer one.

## Reproduce

```sh
go build -o /tmp/hafformat ./spike/hafformat   # needs internal/hdiffpatch/omp/target built
hafformat profile FILE          # entropy and zstd ratio per 64 KiB
hafformat scan FILE             # compressed-stream signatures, inflate attempts
hafformat tree FILE.haftlt      # the .haftlt section table
hafformat cdc BASE TARGET       # shared chunks at 4/16/64 KiB (HAF_AVG=n for one size)
HAF_ESTIMATE=1 hafformat cdc BASE TARGET   # plus the zstd -19 chunk-store estimate
hafformat delta BASE TARGET     # today's store: target alone + base as delta
```

Files were exported from the trial store with
`reassemble -store STORE get -o FILE HASH` (VIT_NA.hafp07: 00cee953… release A, dafd23e3…
release B).
