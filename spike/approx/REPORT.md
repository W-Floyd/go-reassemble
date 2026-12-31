# Approximate decoders

Some files decode, but no op encodes them again to the byte. If an op gets near, and always gives
the same bytes, can the file be kept as that op's output and a delta?

**Yes, with nothing new in the library, but only for some formats, and one real store has no file
that needs it.** Not worth building until a new decoder wants it.

## How

    plain  --lz4@1-->  approximation  --hdiffpatch@1 + patch-->  the file

The analyzer encodes the plain text itself, emits the result as a synthetic child, which the exact
analyzer then opens like any file, and proposes `hdiffpatch@1` of it. Both ops are frozen already,
the approximation keeps no blob, and the usual proof covers a bad guess. `go run ./spike/approx lz4
FILE...` does so for frames `lz4@1` cannot make, in a memory store: four such frames were stored
whole without it, and all four rebuilt exactly with it.

## Which formats

One 9.2 MB DEX file and one 8.1 MB arm64 library, each compressed two ways by the command line
tools: the delta of one on the other, as a share of the file compressed alone (zstd 3).

| file, from its approximation | DEX | library |
|---|---|---|
| LZ4, linked blocks of 4 MiB, from independent | 0.1-0.3% | 0.0-0.2% |
| LZ4 HC level 8, from 9 | 1.1% | 0.4% |
| LZ4, linked blocks of 64 KiB, from independent | 21% | 20% |
| LZ4 HC level 12, from 9 | 23% | 15% |
| LZ4 `--fast=2`, `--fast=8`, from the default | 50%, 62% | 26%, 31% |
| xz, nice length 65, from 64 | 97% | 100% |
| gzip level 7, from 6; pigz, from gzip | 97-99% | 99-100% |
| zstd level 4, from 3 | 94% | 98% |
| brotli quality 8, from 9 | 99% | 100% |

It needs output in whole bytes that falls back into step after a difference. LZ4 does. With an
entropy coder, one different match changes every byte after it: those need their choices corrected
before they are coded, as preflate and rankflate do for deflate.

It also needs the plain text to be of use: stored already, or like other files. Alone it loses.
The DEX file as linked LZ4 is 3.9 MB stored whole; opened, 3.9 MB of plain text and 0.8 of delta.
And a range of the file is built from its start, as with any `hdiffpatch@1`.

## In a real store

139 GB stored, read on 2026-12-31.

- **LZ4 in EROFS images**: of one image's 109,664 blocks, none differed. Its residue is structure,
  not blocks. All residues are 0.53 GB; 0.37 of that is two parts of a split image not yet joined,
  which hold other partitions.
- **LZ4, xz and device tree files refused**: none in a sample of 5,000 blobs, drawn by stored size.
- **Deflate streams kept whole: 1.32 GB in 922**, not for want of an approximation. See below.

## Found on the way: deflate streams rankflate would take

preflate refuses these with `NoCompressionCandidates`, and rankflate was only tried when corrections
passed the limit. Of 30 drawn by size, rankflate takes all 30, with side information of 0.4% of the
stream. It is now tried whatever preflate's reason (`analyze/deflate`): the analyzer opens the 28 of
1 MiB and up, and each rebuilds exactly. 1.16 GB of the 1.32 is in streams that size. Of those of
4 KiB to 1 MiB, 777 in 31 archives, rankflate takes all 60 drawn at random; `rankflateRefused` is now
4 KiB, not 1 MiB. Nearly all share one encoder, and 56 took parameters fitted on an earlier one.

Opened, they take 7% more alone (89.6 MB of streams, 95.9 of plain text at zstd 3). The gain is in
what is alike: of two versions of one library, 32.8 MB each as streams, the second is a 32.1 MB
delta on the first, and 6.0 MB between their plain texts (`zstd -19 --patch-from`). How many of the
922 have such a pair was not counted.

## Where it could be used

- **ODEX to DEX** (`../deodex`): 20% of files come out valid but not the original. Kept as a child,
  with what makes the ODEX file from it, they could be browsed. That needs dexopt's changes as an op;
  it was not tried, and saves no space.
- **Native code from DEX** (`.odex`, `.oat`, `.art`: about 2.2 GB stored): the op would be the
  compiler, a release for each. Not tried.
- **JPEG, lossy WebP, video**: pixels take more than the file does. No.
