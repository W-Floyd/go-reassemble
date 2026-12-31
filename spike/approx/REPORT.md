# Approximate decoders

Some files decode, but no op encodes them again to the byte. If an op gets near, and always gives
the same bytes, can the file be kept as that op's output and a delta?

**Yes, with nothing new in the library, but only for some formats.** For LZ4, one real store has no
file that needs it. For ODEX files it is the wrong question: the compiler in the same system image
makes 183 of 190 again to the byte, and the other 7 are small deltas on what it makes. That is worth
building, if an op may run a program: see [Native code from DEX](#native-code-from-dex).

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

## Native code from DEX

The `.odex` files in the store are all ART's: native code that `dex2oat` compiled from the DEX files
of an app or a library, which are stored too. `odex.py` runs the `dex2oat` of a system image on that
image's own DEX files, class path and boot image. An ODEX file's header has nearly every argument:
filter, collector, instruction set, class path. The rest are the same for all.

Two system images of one maker, OAT versions 236 and 244:

| image | ODEX files | exact | stored now | then | VDEX files, exact |
|---|---|---|---|---|---|
| 236 | 116, 45.9 MB | 112, 28.6 MB | 18.9 MB | 0.39 MB | 116 of 116 |
| 244 | 74, 50.6 MB | 71, 40.3 MB | 19.2 MB | 0.15 MB | 74 of 74 |

"Then" is the deltas of the 7 that differ, each 1.1-7.6% of the file alone. In the one of them read
closely, stubs of native methods that return an object lack a short cut, so the maker's compiler was
probably of another revision than the one in the image. That is the approximation at work: the
delta costs little although every address after a stub moves. All 116 files take 7 seconds on arm64.

Every input has to be right. One 4.8 MB ODEX file, as a share of it alone:

| made with | delta |
|---|---|
| nothing: on its DEX file | 94% |
| the right compiler, no boot image | 64-66% |
| a stock compiler and framework of the same OAT version | 18-21% |
| the image's own, one of its two boot images | 11-12% |
| the image's own, both | 0 |

(Of three builds of one app, though not every row is of all three.)

### What it would take

- **An op that runs an arm64 program** from the store, on Linux system calls, with files as inputs.
  What is frozen is the machine, not the compiler. On amd64 that is an emulator; its speed was not
  measured. The program comes out of an archive, so it must be held to its inputs and output.
- **Many inputs to a recipe**: the compiler and its libraries, the boot image, and every JAR file of
  the class path. All are stored for other reasons, but a build of one file needs them all.
- **A range of a file is built whole**, 0.4 s at most for 5 MB, and more under emulation. Served from a
  mount, it needs the cache.
- **Inputs from other partitions.** The class path crosses them: here 2 JAR files for each image.
  Of 1.93 GB of ODEX files stored, 0.44 GB is in images that hold the compiler. The other 1.49 GB is
  in 419 images or archives without it, most of them presumably partitions beside one that has it.

Not tried: ODEX files outside the system partition, the boot images themselves (`.oat` and `.art`,
0.5 GB stored), other makers, and OAT versions but these. The app image files (`.art`) beside 4 of
the ODEX files did not come out exact.

## ODEX to DEX, Dalvik's

The older kind is a DEX file with its instructions changed in place. None are in the store. In the 28
framework files of Android 4.3, taken back to DEX files by `go-dex` (24 exact), the ODEX file is a
delta of 20.6% on its DEX file. But the DEX file is stored nowhere else, so both take 11.2 MB for
9.9 MB of ODEX files alone. An op for `dexopt` could bring that to 9.1 MB at best, and is not worth it.

## Elsewhere

- **JPEG, lossy WebP, video**: pixels take more than the file does. No.
