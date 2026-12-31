# Compressing again without the search

An op that compresses again spends its time on the encoder's search. Can a cheaper search get near,
and a patch do the rest?

**Yes for LZMA, 3 to 4 times as fast on binaries, for 21-23% of the stream kept beside its plain
text. For deflate `rankflate@1` is this already. For the rest it does not pay.** Not worth building
for the store looked at: it has some 30 `xz@1` recipes and no `lzma@1`.

All on an M4 Max, on a 9.2 MB DEX file, an 8.1 MB arm64 library, and 12 MB of Go source in a tar.
Speeds are of plain text. The server is slower; nothing was run there.

## Patching the bytes

What was asked, literally: the cheap level's file, and an hdiffpatch delta to the wanted one, as a
share of that compressed alone. DEX, library:

| wanted | from | delta | the search is faster by |
|---|---|---|---|
| LZ4 HC 9 | HC 3 | 12%, 6% | 1.4-1.7 |
| LZ4 HC 12 | HC 9 | 20%, 12% | 3 |
| xz -6 | -0, -3 | 100% | |
| zstd -19 | -3, -9 | 100% | |

With an entropy coder, one other match changes all the bytes after it. LZ4 has none, but HC 9 is
some 80 MB/s a core already, over 1.4 TB of the store's images, and 6-12% of those is much to keep
for less than twice that. HC 12 gains more, and is 3.4 GB.

## Patching the choices: LZMA

So patch before the entropy coder: guess each literal, match and repeat from a cheap search of the
plain text, keep what the guess got wrong, and code the choices as LZMA. Each guess is made after
the last was corrected, so an error does not spread. `lzma/main.go` does it, either way, and what it
rebuilds is compared with the stream: all were exact.

The search is the last place with the same 2, 3, 4 and 6 bytes, from tables, where the encoder has a
binary tree. MB/s; "2 cores" has the search and the coding on one each, where go-lzma's encoder uses
3 (`Workers` 2):

| stream | kept | 1 core | encoder | 2 cores | encoder, 3 |
|---|---|---|---|---|---|
| DEX, -6 | 23% | 18 | 4.2 | 31 | 8.7 |
| library, -6 | 21% | 15 | 4.9 | 27 | 10 |
| source, -6 | 46% | 78 | 9.3 | 112 | 19 |
| DEX, -9e | 23% | 18 | 4.4 | 32 | 9.0 |
| library, -9e | 21% | 16 | 4.8 | 32 | 9.6 |
| source, -9e | 48% | 82 | 3.7 | 116 | 7.6 |

More search keeps less, and soon costs what it saves. For -6 on 2 cores, DEX, library, source:

| search | kept | MB/s |
|---|---|---|
| none | 56%, 58%, 85% | 51, 40, 234 |
| tables of 2, 3, 4, 6 bytes | 23%, 21%, 46% | 31, 27, 112 |
| and 5, 8, 12 | 17%, 16%, 32% | 18, 14, 53 |
| of 2, 3, 4, 6, and 16 of a chain | 17%, 12%, 32% | 9, 7, 85 |

The coding alone is 51, 39 and 266 MB/s on a core, so that is the most there is to gain.

## Deflate

`rankflate@1` replays the encoder's search in full by default, and can cut it short. zlib level 9:

| | zlib | rankflate, in full | 8 candidates | 1 candidate |
|---|---|---|---|---|
| kept: DEX, library, source | 0 | 0.07%, 0.05%, 0.15% | 4.9%, 2.9%, 9.8% | 8.9%, 6.9%, 19% |
| MB/s, 1 core | 15, 17, 79 | 28, 26, 92 | 41, 38, 161 | 44, 44, 158 |
| MB/s, 8 cores | the same | 189, 162, 526 | 285, 241, 752 | 195, 264, 794 |

In full it is the better trade: nearly nothing kept, and it is faster than zlib, as its chunks are
rebuilt at once. The store's `zlib@1` streams are about 1 KB each and 1.6 GB in all, too small for
that to matter.

## If LZMA turns up

- **As a copy, not a recipe.** `lzma@1` is slow enough that its streams are kept whole under
  `cache/`. Corrections would be a copy of a fifth the size at tens of MB/s, and as little depended
  on: the recipe stays the encoder's.
- **Or for a stream whose encoder is not known.** The choices need not be of any encoder there is, as
  with rankflate, so what `lzma@1` and `xz@1` refuse could be opened. That may be the better use; no
  such stream was tried, nor how many there are.
- **Not done:** LZMA2 (its chunks), points to begin a range at, bounds on hostile input, and better
  guesses: the model has one context for each choice, with nothing mixed.
