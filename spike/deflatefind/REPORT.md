# Naming the encoder of a deflate stream

Could an op that names one of go-deflate's encoders take the place of preflate's and rankflate's
side information, for streams zlib@1 does not take?

**It could, for nearly all of them, but is not worth building: rankflate already needs 0.01-0.1% of
such a stream, and keeps range reads and several cores. What pays is to do again the streams stored
before it knew their encoder: some 7.3 GB of the store looked at, by `rescan --redo`.**

## What there is

A store of 1.96 TB on disk, 76.7 TB of packages. Streams not in zlib@1, all counted (`census`):

| | streams | compressed | side information |
|---|---|---|---|
| preflate@1 | 25,647 | 147 GB | 1.43 GB |
| rankflate@1 | 45,682 | 1,491 GB | 6.43 GB |

That is 0.4% of the store. Many are zlib's own: `zlib-upto` sends streams over 256 KB elsewhere.

## Who made them

533 streams, up to 14 of each op, size and share of side information, their first 1 MB (or all, up
to 4 MB) compressed by every encoder (`place`, `match`). Scaled up to all:

| encoder | streams | compressed | side information |
|---|---|---|---|
| 7-Zip, level 5 | 24,800 | 257 GB | 6.97 GB |
| GNU gzip or Info-ZIP, level 6 | 25,800 | 1,028 GB | 0.40 GB |
| zlib, level 6, memLevel 9 | 4,000 | 44 GB | 0.004 GB |
| zlib, level 1 | 3,900 | 30 GB | 0.01 GB |
| only the start fits | 4,600 | 23 GB | 0.39 GB |
| none | 8,200 | 254 GB | 0.05 GB |

The last two rest on few samples. Streams that could not be placed in a file of a package (19% of
the bytes, most of the tiny ones) were not sampled. A start that fits proves little: of 23 whole
streams of 8 to 194 MB, 22 were exact and one went its own way after 1.5 MB.

## Against rankflate

Whole streams (`bench`), MB/s of plain text, on an M4 Max that had other work:

| stream | encoder, 1 core | rankflate, 1 core | 8 cores | side now | side stored |
|---|---|---|---|---|---|
| 7-Zip, 69 MB | 18 | 17 | 132 | 0.03% | 4.3% |
| 7-Zip, 87 MB | 28 | 25 | 188 | 0.01% | 2.0% |
| 7-Zip, 90 MB | 24 | 23 | 172 | 0.02% | 2.3% |
| gzip, 74 MB | 48 | 53 | 374 | 0.01% | 0.01% |
| zlib -1, 10 MB | 61 | 36 | 179 | 0.00% | 0.01% |

The encoder is no faster on a core, cannot use more, and must start from the beginning for a range.

## What is left to win

The 7-Zip streams were stored before rankflate's model of that encoder. 111 whole samples that keep
over 2%, analyzed again: 5.6-17.7% became 0.03-0.07%. Streams that keep 1% or more:

| | streams | compressed | side information |
|---|---|---|---|
| rankflate@1 | 22,821 | 127 GB | 6.01 GB |
| preflate@1 | 10,832 | 15 GB | 1.37 GB |

`rescan --redo deflate --redo-op rankflate@1 --redo-min-side 1` is for the one, and the same with
`preflate@1` and `--tune rankflate-from=1` should be for the other. Neither was run.
