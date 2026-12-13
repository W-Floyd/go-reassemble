# Spike: similarity hashes for finding delta bases

**Question.** Which similarity hash finds an object's likeliest delta base, at what cost?
Delta search today takes bases from the same path (version numbers stripped) and screens
each by the share of its 8 KiB content-defined chunks the target holds, skipping under 2%.

**Answer.** MinHash over sampled 64-byte windows. It tracks how well a delta does on every
synthetic and real pair tried, runs at 357 MB/s a core on the trial server, and its band keys
index by exact match. TLSH and ssdeep do not track delta quality, and are 10× slower. The
chunk screening in use today turns away real deltas: a map file whose delta is a seventh of
it shared 1.2% of its chunks.

## The candidates

- **TLSH** (`github.com/glaslos/tlsh`): byte-trigram distribution; a distance, compared pair
  by pair.
- **ssdeep** (`github.com/glaslos/ssdeep`): context-triggered piecewise hash; a 0..100 score
  between hashes made at compatible block sizes.
- **Chunk MinHash**: 128 minima over the hashes of 8 KiB content-defined chunks, as delta
  screening chunks. Estimates the share of chunks two objects have in common.
- **Window MinHash**: 128 minima over sampled 64-byte windows. The chunker's gear hash depends
  only on the last 64 bytes read; positions where its low 8 bits are zero (one in about 256)
  are kept as features. An edit changes only the samples within 64 bytes of it, so edits a
  few KiB apart, which spoil every chunk, leave most samples alone.

Both MinHashes split 128 minima into 32 bands of 4: two objects sharing a band key are
candidates, found by exact match in an index.

## Speed

`go run ./spike/simhash speed`, 256 MiB, one stream.

| | Trial server (Xeon E5-2698 v4, load ~6) | Apple M4 Max |
|---|---|---|
| TLSH | 31 MB/s | 130 MB/s |
| ssdeep | 77 MB/s | 556 MB/s |
| Chunk MinHash | 880 MB/s | 2,184 MB/s |
| Window MinHash | 357 MB/s | 1,258 MB/s |

## Quality, synthetic

`go run ./spike/simhash synthetic`: 16 MiB of half noise, half pattern in 4 KiB blocks, as
map data reads, against variants; delta/alone is a best-level zstd delta over the variant
compressed alone (under 0.5 is a delta worth storing).

| Pair | TLSH diff | ssdeep | Chunk MH | Window MH | Chunk share | Delta/alone |
|---|---|---|---|---|---|---|
| identical | 0 | 100 | 1.000 | 1.000 | 1.000 | 0.000 |
| 64 B edits every 256 KiB | 3 | 0 | 0.914 | 1.000 | 0.931 | 0.001 |
| 1 B edits every 6 KiB | 1 | 0 | 0.055 | 0.984 | 0.048 | 0.001 |
| insertion near the start | 1 | 99 | 0.992 | 1.000 | 0.999 | 0.000 |
| half shared | 11 | 75 | 0.352 | 0.305 | 0.500 | 0.494 |
| a third shared | 11 | 60 | 0.195 | 0.219 | 0.333 | 0.660 |
| 1 MiB blocks shuffled | 1 | 0 | 0.984 | 1.000 | 0.981 | 0.000 |
| unrelated, same kind | 12 | 0 | 0.000 | 0.000 | 0.000 | 0.990 |
| unrelated noise | 288 | 0 | 0.000 | 0.000 | 0.000 | 1.000 |

## Quality, real

`simhash pair` on navigation members of the two releases on the trial server (release A
against release B, the same path unless noted).

| Pair | TLSH diff | ssdeep | Chunk MH | Window MH (bands) | Chunk share | Delta/alone |
|---|---|---|---|---|---|---|
| `Map/VIT_NA.hafls`, 25 MB | 3 | 0 | 0.000 | 0.711 (8) | 0.012 | 0.140 |
| `ResW/VIT_NA_SYMBOL_48.hafmma`, 47 MB | 6 | 36 | 0.312 | 0.781 (9) | 0.522 | 0.091 |
| `POI/NA_POI_MATCHINFO.mpd`, 115 MB | 20 | 0 | 0.000 | 0.055 (0) | 0.000 | 0.999 |
| `ParkingDetailInfo.db` (SQLite), 46 MB | 13 | 0 | 0.000 | 0.016 (0) | 0.000 | 0.871 |
| `NA_MIDCLASS_POI_12.mpd`, 36 MB | 28 | 0 | 0.000 | 0.055 (0) | 0.000 | 0.905 |
| POI_12 against POI_36 (different files) | 242 | 0 | 0.000 | 0.000 (0) | 0.000 | 1.000 |
| `Map/VIT_NA.hafp08`, 622 MB | 7 | 0 | 0.281 | 0.758 (11) | 0.471 | not run: over the in-process delta window |

Window MinHash puts the pairs that delta well at 0.71 to 0.78 and those that do not at 0.06
or under, with a band shared only by the former. TLSH ranks the SQLite pair (no delta) closer
than the POI pair, and the map file closer than either; ssdeep scores nearly everything 0.
The 622 MB map file scores like the pairs that delta well, a sign that the large map files,
over today's 256 MiB delta limit, would delta too.

## What it would mean

- **Screening**: rank candidate bases by window MinHash and skip under about 0.1, in place of
  the chunk share and its 2% gate, which turns `VIT_NA.hafls` away (1.2% shared, delta 0.14).
- **Finding bases beyond the same path**: store each object's 32 band keys in an index (an
  exact-match table, as the alias tables are); an object's candidates are those sharing a
  band, ranked by MinHash. A renamed or moved file finds its earlier release. Bands of 4
  catch pairs above about 0.5 reliably; bands of 2 (64 keys) reach about 0.3 at twice the
  rows.
- **Where it is taken**: in the alias step or by `pack`, many objects at once, off the read
  pass: about 3 CPU-seconds a GB on the server.
- **Storage**: 128 minima (1 KiB) and 32 band keys an object, or fewer minima if ranking
  needs less precision: about 1.3 GB a million objects as measured here.

## Not tried

- Fewer minima (64) or other sampling rates (1 in 128, 1 in 512).
- Windows other than 64 bytes; the gear hash fixes 64 unless it changes.
- Similarity of compressed members (zip, gzip): a MinHash of the stored bytes, after
  decomposition, is what deltas are made of, so it is the right input.

## Ground truth with HDiffPatch

Later measurements used HDiffPatch's in-memory diff (`hdiffz -m`, patch compressed with zstd
level 9), which beat every zstd delta on real map files, as the truth. Twelve pairs: nine
at one path in both releases, three of different files. Delta and screen are a share of
the target compressed alone with zstd -9; the screen is `hdiffz -s-64 -c-zstd-3`.

| Pair | `-m` delta | `-s-64` screen | MinHash, 64-byte windows | 32-byte windows |
|---|---|---|---|---|
| `VIT_NA.hafls` | 7.5% | 17% | 0.711 | 0.828 |
| `VIT_NA_SYMBOL_48.hafmma` | 3.6% | 8.5% | 0.781 | 0.977 |
| `NA_MPDADD.mpd` | 12.7% | 16% | 0.844 | 0.961 |
| `VIT_NA.haftlt` | 16.2% | 27% | 0.625 | 0.656 |
| `NA_POI_MATCHINFO.mpd` | 34% | 87% | 0.055 | 0.164 |
| `ParkingDetailInfo.db` (SQLite) | 31% | 118% | 0.016 | 0.047 |
| `VIT_NA_SIGN.hafaip` | 40% | 116% | 0.008 | 0.000 |
| `NA_MIDCLASS_POI_12.mpd` | 55% | 108% | 0.055 | 0.062 |
| `NA_MIDCLASS_POI_42.mpd` | 54% | 108% | 0.047 | 0.102 |
| different files | 100% | 110% | 0.000 | 0.000 |
| different files, same kind | 103% | 129% | 0.000 | 0.000 |
| different files, other kind | 100% | 116% | 0.000 | 0.000 |

- Every same-path pair is related, including some that share no windows at all (the sign
  file changes approximately everywhere): a same-path candidate is worth a full diff
  whatever its MinHash.
- The cheap streaming screen rejects exactly those approximate pairs, so it is no gate.
- Every pair of different files scored 0.000 at both window sizes, and every related pair
  but one more than 0: for candidates found at other paths, MinHash above about 0.02 at
  either size is the gate.
