# zstd frames

Can a `.zst` be stored as what it holds, and compressed again to the byte?

**Yes**, as `xz@1` and `lz4@1` do it: find the release of libzstd and the settings by trying them.
Every one of the 42 frames tried was found.

| frames | made by |
|---|---|
| 27 Arch packages, 2020 on | 1.4.3–1.4.5, 1.5.0, 1.5.1–2, 1.5.4–5, 1.5.7–1.6.0, at 20 |
| 8 in conda packages | 1.5.6 or a neighbour, at 19 |
| 2 Fedora RPM payloads (38, 40) | 1.5.1–2, 1.5.4–5, at 19 |
| 5 `.tar.zst` of releases, 1.7 to 209 MB | 1.5.7 (or 1.6.0), at 19, multithreaded |

Settings that make the same frame are not told apart; any of them will do. The packages were made on
x86-64 and found on arm64.

## What decides the bytes

- The release. How many of the 15 from 1.3.8 to 1.6.0 differ varies by level (`-classes`): 3 at 15,
  5 at 3, 8 at 19 (1.3.8–1.4.0 | 1.4.3–5 | 1.4.8–9 | 1.5.0 | 1.5.1–2 | 1.5.4–5 | 1.5.6 |
  1.5.7–1.6.0), 10 at 22, which tells 1.4.8 from 1.4.9 and 1.5.7 from 1.6.0 too. Measured on 4 MB
  of one tar: releases that agree there could differ elsewhere.
- Level, window, long-distance matching, and whether the size was known, which the header says.
- One thread or jobs. The CLI makes jobs even with one worker. How many workers never matters.
- Streamed or in one call. The size of what is fed hardly does: of 30 cases, 1.5.7 at level 1, fed
  1 MiB at a time and not 128 KiB. An op must fix it at 128 KiB.

## Cost

- Finding: 1,740 settings screened by the first 128 KiB, then 1 MiB, then whole. 1–3 s for
  packages, up to 52 s for 68 MB at 19 on 5 cores. Every setting still tied after 1 MiB is run to
  the end; an analyzer would stop at the first that is exact.
- Building: 68 MB at 19 in 13.5 s with one worker, 9.8 with four, the same bytes.

Two releases of one 30 MB boot archive, after pack (trash left out):

| | stored |
|---|---|
| the two `.zst` | 61,411,771 |
| what they hold | 30,359,424 |

## If built

- `zstd@1`, `inputs: [plain]`, `params`: the frames, each with release, level, window, long, jobs,
  size known, checksum, one call. The analyzer is as `analyze/xz`.
- The encoders are the decision. Either vendor 8 releases' C (10 to tell all at 22), compression only, symbols
  renamed (about 1.5 MB of source each; 0.5 MB of binary with the decoder), or port them as go-lzma does
  liblzma. C first: it is exact by construction, and a port can replace it behind the same op.
  `internal/libzstd` is 1.5.7 already, which alone finds the 5 `.tar.zst`.
- Jobs do not depend on each other's output, only on the plain text before them, so a range of a
  large frame could be built from the job it is in. Not tried.

## Not covered

- klauspost's encoder: tried where libzstd fails, which never happened, so untested.
- Dictionaries, `--rsyncable`, `--adapt`, other job sizes or overlaps, explicit search parameters,
  Debian's and Ubuntu's packages (the mirror refused), kernels and modules, filesystems' blocks.
- A frame no setting makes stays whole. There is no record of differences, as preflate has.
- 1.3.4 did not load (an older API); 1.3.8 is the oldest tried.

The libraries are not in the repository: build each release's `lib/` as `zstd-VERSION.dylib`
with `-DZSTD_MULTITHREAD`, and give their directory.
