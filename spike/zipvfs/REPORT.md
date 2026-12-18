# ZIPVFS spike

Question: can go-reassemble decompose the SQLite ZIPVFS databases in navigation map packages (969 `PREBUILT/<ver>/UFI_*.db`, 25.4 GB of a ~29 GB tar) so consecutive releases dedup?

Short answer: the ZIPVFS layer decomposes cleanly and byte-exact, but alone it buys almost nothing: no decompressed page is shared between releases. The win is two layers down, in the zlib blobs stored in the SQLite rows: their inflated content deltas to ~16% of the file.

Samples: UFI_MD.db from ccIC 001.029 (A, 538 MB) and 001.031 (B, 604 MB), PREBUILT/6_17_25; UFI_COMMON_TILE.db from both as a check.

## Format, as found
Matches https://www.sqlite.org/zipvfs/doc/trunk/www/fileformat.wiki, plus what it omits:
- 0-99: the plain database header with "SQLite format 3\0" replaced by "ZV-zlib" zero-padded to 16; 100-199 ZIPVFS header, big-endian. iVersion 1, page 4096, no gap.
- Page map at 200, 8 B/page: off:40|size:17|unused:7. The offset is the slot's (its 6-byte header), not the image's. unused=127 escapes to payload-size from the slot header (490 entries in A).
- Slot: page:31|payload:17, image, padding; payload = image + padding.
- Images: zlib (78 9c), one whole stream each, inflating to exactly 4096 B; every image is stock zlib -6 output. Ratio 1.20x (UFI_MD), 1.04x (COMMON_TILE); ~7% are >= the page size.
- Not in the doc: slack between page map end and iDataStart (A: 2549 zeros); trailer past iDataEnd to the 4096 multiple (A zeros, B 3447 stale non-zero bytes); padding and free slots hold stale bytes.
- Decompressed pages form a valid SQLite DB (integrity_check ok).
- A was updated in place (137 free slots, 14,578/158,003 slots out of page order); B looks freshly written (none; page 1 written last).

## Byte accounting
Parse + Regions tile every file exactly. A 538,361,856 B / 158,003 pages: images 99.50%, page map + slot headers 2,212,042, padding+free+slack+trailer 490,344. B 603,742,208 B / 176,699 pages: images 99.59%, map + slot headers 2,473,786, trailer 3,447. Rebuild from residue + plain pages + preflate corrections (originals' images cleared): byte-exact, all four files.

## Dedup (B vs A)
pages 0/176,699; images 0; rows with identical DataBlob 549,894/1,631,866, 56.8/545.8 MB (10.4%). Every row stores UpdateDate (2512151 / 2605151), so every leaf page changes; 63% of rows (470 MB) change blob (and MD5 = md5(DataBlob)); 52k rows (19 MB) new. DataBlob = uint32le size || zlib -6 (100% of a 1/50 sample reproduced). COMMON_TILE: same schema, mostly FORMAT_V blobs.

zstd -19 --long=30, delta from A (alone): ZIPVFS 601.6 MB (-); plain DB 477.8 (530.9); inflated blobs in key order 95.7 (303.1); key/MD5/date as text 23.7 (30.1).

## preflate (outer pages)
All images exact after stripping 78 9c and adler-32. Corrections 1.02% (B 6.13 MB), p50 32 B, p99 64, max 95; 125,517 distinct (4.5 MB). Whole-file analyze+rebuild 10 s/16 cores. At blob level ~1.6M x 30 B ~ 50 MB/release.

## Recommendation
1. No per-page members (177k/file x 969 files, none shared, ~32 B corrections each).
2. zipvfs analyzer+op: members residue (~2.5 MB incl. stale bytes) + plain DB in page order; op regenerates each image with a pinned zlib -6 (cgo zlib or a verified port; Go/klauspost flate don't match zlib), optional per-page preflate corrections fallback; recipe zipvfs@1 [residue, plaindb]. Not splice@1: images must be regenerated.
3. Alone ~10%; the gain needs a SQLite blob analyzer: skeleton + one DataBlob stream, the stream from one inflated-plain object + size index with the same pinned zlib -6. Few large members keep minhash+zstd-patch effective.

Pitfalls: slot offsets (image = +6); unused=127; stale padding/free/trailer; record order != page order; maps/iDataStart differ between releases; images can exceed the page; blobs span overflow chains (to ~100 KB); per-DB blob encodings; pin the zlib version.

## Reproduce
go run ./spike/zipvfs/cmd/zipvfs-spike stat|dedup|preflate|inflate; scripts/blobs.py, scripts/outer6.py (python3 -I) with sqlite3 and zstd.
