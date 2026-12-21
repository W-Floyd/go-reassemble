# Spike: PNGs as lossless WebP

**Question.** [imageflate](../imageflate/README.md) found inflating PNGs grows the store, and
left lossless WebP untried. Would storing a PNG's pixels as lossless WebP, plus what rebuilds
the PNG byte-exact (its other chunks, row filter bytes, deflate corrections), be smaller? And
do unfiltered pixels delta better between releases than filtered rows?

**Answer.** WebP: yes, about 30% of PNG bytes. Unfiltering: no, worse both alone and as a
delta.

Sample: 1,500 distinct PNGs drawn at random from a store holding 69k (1.9 GB) of them, the store
read-only; 1,482 parsed (35.0 MB). Plus 150 paths with two releases' PNGs. Sizes are zstd at
its best level.

| Stored as | Bytes |
|---|---|
| the PNG | 34.51 MB |
| filtered rows + other chunks + preflate corrections | 36.85 MB |
| pixels + filter bytes + other chunks + corrections | 41.48 MB |
| **lossless WebP + filter bytes + other chunks + corrections**, on the 1,474 it reproduced | **21.71 MB** (those as PNGs: 31.86 MB, −32%) |
| smallest of PNG, filtered rows, WebP, per file | 24.17 MB (−30%) |

WebP (`cwebp -lossless -exact -z 9`, decoded by `dwebp`) gave back the PNG's own pixels on
1,474 of 1,482, palettes with transparency included: palette entries were unique, so pixels
map back to indices, on all but one. The other 7 were RGB with a `gAMA` chunk, which cwebp's
PNG reader most likely applies; an encoder fed the pixels would not. Re-filtering the
unfiltered rows with their filter bytes gave the inflated stream back on every file.

Rebuilding needs only a lossless WebP decoder (exact by its spec; Go's `x/image/webp` has
one), the filters, and preflate's rebuild: the encoder runs at ingest only, so its output need
not be reproducible. Its cost: 11.5 CPU-minutes for the 32 MB (`-z 9`); lower levels not tried.

Changed PNGs, 150 pairs (4 with the same pixels), the newer one's bytes:

| | Bytes |
|---|---|
| alone | 3.97 MB |
| delta of filtered rows | 3.35 MB (−16%) |
| delta of pixels | 4.30 MB |
| delta of the PNG files | 3.95 MB |

Filters are PNG's prediction, which zstd and HDiffPatch both use: removing them loses.

preflate against rankflate (`../pngflate`): both rebuild every stream. preflate's corrections
are 2.4%, 4.7% and 21% of the stream at p10, p50 and p90; one stream of 1,482 passed 25%.
rankflate's side information is smaller (35.7 MB stored against preflate's 36.8 MB) but its
per-stream detection made it 3.5 minutes on one core to preflate's 11 s.

`go run ./spike/pngwebp SAMPLEDIR PAIRSFILE PAIRDIR` logs a line a PNG, totals every 100.

Not tried: `-z` below 9; WebP of the newer PNG of a pair against its filtered-row delta;
16-bit and interlaced PNGs, which the sample had none of.
