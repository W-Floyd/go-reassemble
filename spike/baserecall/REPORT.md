# Finding a base by content: minhash bands against an anchor index

Pack finds bases by path and by minhash band search (objects sharing a band key with the
target). Could an anchor index (`internal/anchors` keys, key -> objects, objects ranked by
the target's keys they hold, keys held by more than 8 objects ignored) replace both?

Index: the 279 files of 64 KiB or more in Go 1.27.3's darwin/arm64 toolchain (157 MB).
Targets: 1.27.4's changed files at the same paths, and synthetic variants of 1.27.3's: a byte
changed every 200, 50 or 30 bytes (rows of a database rewritten), the first half then new
bytes, thirds of three files, a fifth moved from the start to the end. A hit is the base
among the first 4 ranked (pack tries 3 found by content, after those at the path):

| target | count | minhash bands | anchor index |
|---|---|---|---|
| next release | 18 | 18 | 18 |
| edits every 200 B | 15 | 15 | 15 |
| edits every 50 B | 15 | 12 | 13 |
| edits every 30 B | 15 | 0 | 15 |
| half new | 15 | 14 | 15 |
| thirds of 3 files, all 3 found | 15 | 8 | 11 |
| a fifth moved | 15 | 15 | 15 |

Minhash's features are 32- and 64-byte windows: an edit every 30 bytes leaves none of them,
and the target matches nothing. An anchor's point and key are made of 16-byte spans, the
key the least of those in the 256 bytes after the point, so about half of them survive and
the base still collects the most votes. The trial's three dense-change files that only the
path paired (minhash similarity 0.02-0.05, deltas 40-48% of the file alone, 27.6 MB saved)
look like this case.

Search over 108 targets: minhash 0.16 s, anchors 0.27 s, both including hashing the
target. Most targets here are under 1 MiB, ~7 anchors each at 64 KiB: few votes, yet enough.

Open: the same on trial objects, with pack's recall logging (paths' deltas also found by
content); the index as a store table, its size, and the stop list's bound at store scale.

Sampled (`SAMPLE_MAX=n`: each object indexed by at most about n keys, `anchors.Sample`, a
key held counting as many as it was sampled from): at 64, 4,075 keys indexed of 11,822, every
row the same; at 16, 2,213, one "half new" base out of the top 4; at 4, recall falls on most
rows. Pack indexes at most 256.
