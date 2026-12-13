# Spike: PNG image data as filtered rows or pixels

**Question.** Would turning images into uncompressed image data (PNG's zlib stream inflated
by preflate, as filtered rows or unfiltered pixels) compress or delta better than storing
them whole?

**Answer.** Not for the trial packages. preflate reproduces every PNG, but these PNGs are
compressed harder than zstd's default level manages, so inflating them grows the store, and
changed images barely delta in any form. Images are about 1 GB of a 40 GB store.

Measured by `imageflate STORE` on the trial store after ingesting two releases
(debian-hp-z440; 11.3 min, 205% CPU):

| Kind | Count | Bytes |
|---|---|---|
| PNG | 25,024 | 615 MB |
| WebP, lossless | 10,103 | 333 MB |
| WebP, lossy | 438 | 22 MB |
| JPEG | 3 | 0.9 MB |
| named as an image, not one by content | 988 | 36 MB |

PNG (4 interlaced or unparsed left out):

| | Bytes | Of stored |
|---|---|---|
| image data as stored (zlib) | 606 MB | 100% |
| inflated, filtered rows | 5,116 MB | |
| filtered rows, zstd default | 666 MB | 110% |
| pixels, zstd default | 828 MB | 137% |
| preflate corrections | 20 MB | 3.4% |

preflate reproduced 25,020 of 25,020, at about 1.3 MB/s (475 s): small streams pay its fixed
cost each. Pixels compress worse than filtered rows because PNG's compression comes from its
row filters.

Changed PNGs (699 pairs, same path, two contents), best-level zstd delta over the image
alone: as PNG 98%, as filtered rows 79%, as pixels 75%: about 3 MB saved in all.

Not tried: stronger compression at rest (zstd -19, long windows) for inflated rows, which
might beat the stored deflate, though the gain is bounded by the 606 MB; lossless WebP,
which has no byte-exact reflate.
