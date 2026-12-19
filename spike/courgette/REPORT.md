# Courgette-style executable deltas

Does encoding branch targets as label indices (Courgette; docs/plan.md "Executables") shrink
`hdiffpatch@1` deltas of executables enough to be worth `disassemble`/`assemble` ops?

`go run ./spike/courgette OLD NEW`: AArch64 ELF only. Every word in an executable section that
decodes as B or BL is a site; its 26-bit immediate is zeroed in the image and replaced by an
index (uint32 per site, appended) into a table of target addresses (zigzag-varint deltas).
Assembling is exact (checked, byte for byte, for old, plain-new and adjusted-new). Adjustment:
sites aligned between releases (unique ±2-word context, longest increasing subsequence, one for
one between anchors), their label pairs voted, a new label takes its paired old label's index,
the rest a free index in address order. ADRP/ADD/LDR, data pointers, x86 and Mach-O are not done.

Second round, after reading Zucchini's source: B.cond, CBZ/CBNZ and TBZ/TBNZ as sites too (its
Immd14/19/26), an equivalence-map aligner as its `CreateEquivalenceMap` does it (token views with
branches as label-carrying tokens, seed-and-extend regions in place of its suffix array, sites
paired at the same local offset, labelled by weight, searched again with the labels, twice), and
`-near N`, which leaves branches within N bytes as they are.

Pairs: `cmd/compile` built for linux/arm64 by Go toolchains (35 MB, 11.5 MB of `.text`, 322k
sites, 82k labels). Delta bytes:

| pair | binaries | `.text` alone | `.text`, ranked labels | `.text`, adjusted |
|---|---|---|---|---|
| 1.27.3 -> 1.27.4 (patch) | 8,647,259 | 266,382 | 276,454 (0.96x) | 195,574 (1.36x) |
| 1.26.5 -> 1.27.4 (minor) | 13,256,750 | 2,257,757 | 2,181,778 (1.03x) | 1,951,678 (1.16x) |

(1.27.2 builds the same bytes as 1.27.3.) Whole binaries encoded: 1.01x and 1.02x.

Second round, `.text` alone, delta bytes (plain 266,382 and 2,257,757):

| encoding | patch pair | minor pair |
|---|---|---|
| B/BL, context aligner | 195,574 (1.36x) | 1,951,678 (1.16x) |
| B/BL, equivalence aligner | 196,069 (1.36x) | 1,973,223 (1.14x) |
| all four kinds, either aligner | 198,741 (1.34x) | 2,192,592 (1.03x) / 2,265,144 (1.00x) |
| all four kinds, `-near 65536`, context | 196,008 (1.36x) | 1,853,093 (1.22x) |

## Findings

- **Numbering by address rank gains nothing**: an insertion shifts every later index. Only the
  adjusted numbering helps, and only where alignment holds: 99.7% of new labels paired on the
  patch pair, 46% across a minor release.
- **The Zucchini aligner does not beat the cheap one** here: 318k of 322k sites pair either way,
  and on the minor pair the equivalences pair more sites (186k against 141k) but label no more
  of the targets (38.8k against 37.3k of 82k). The unpaired rest are new or changed functions.
- **Encoding every branch hurts**: B.cond, CBZ and TBZ mostly stay inside a function, so their
  displacement is already the same in the next release; as labels they only add entries
  (270k against 82k) and the minor pair falls to 1.00-1.03x. Leaving branches within 64 KiB
  raw (`-near`) recovers it and passes the B/BL-only result, 1.16x to 1.22x.
- **Branches are 1.2-1.4x of `.text`**, not an order of magnitude: what remains is mostly
  ADRP page/offset pairs and data addresses (not touched), and real code changes.
- **The larger effect is not Courgette, and not hdiffpatch**: delta of each section against the
  same-named old one summed to 0.93 MB against 8.65 MB for the whole binary, but that sum used
  *inflated* sections. The binary's DWARF is compressed in place (`SHF_COMPRESSED`, zlib): six
  sections, 8.0 MB of the whole-file delta (`.debug_info` 3.2 MB, `.debug_loclists` 1.8,
  `.debug_line` 1.8, `.debug_rnglists` 0.9, `.debug_frame` 0.3), since a compressed stream
  changes throughout. Everything else, code, `.rodata`, `.gopclntab`, `.symtab`, is 0.5 MB.
  `spike/wholesplit` shows the raw sections' patches summing to the whole file's (8.64 MB).
- **Inflating them pays, and Go's own compressor reproduces them**: `compress/zlib` at
  `BestSpeed` rebuilds every compressed section byte for byte (`spike/goflatecheck`), with the
  toolchain's own stdlib: Go 1.27.3, 1.27.4 on arm64 and amd64, and 1.26.5 each reproduced by their
  own version, but 1.26.5's streams are not 1.27's (the encoder changed, 5% larger now), so a
  frozen op needs each encoder vendored. Through preflate instead, 5 of 7 sections analyze
  (`.debug_frame` and `.debug_addr`, small, find no candidates), with corrections of 957 KB, 7-8% of the streams.

  | 1.27.3 -> 1.27.4, `cmd/compile` arm64 | stored |
  |---|---|
  | whole binary, hdiffpatch | 8.64 MB |
  | DWARF inflated (preflate), sections split | 0.96 MB corrections + 0.41 MB text deltas (5 sections) + the rest, ~2 MB |
  | DWARF inflated (rankflate), sections split | 0.76 MB side information + 0.45 MB text deltas (all 7 sections) + the rest (0.58 MB), ~1.8 MB |
  | DWARF inflated (exact Go encoder, no corrections), sections split | ~1.0 MB (the inflated per-section deltas: `.text` 267 KB, `.gopclntab` 212, `.debug_info` 348, ...) |

  rankflate (go-rankflate, `spike/wholesplit`) analyzes all 7 sections, K 4-16, 0 adapted chunks,
  side information 762 KB (9% of the streams; as a delta against the old release's it is 757 KB:
  it is entropy coded and does not delta), against preflate's 957 KB for 5. On the minor pair
  (1.26.5 -> 1.27.4) the DWARF alone is 5.2 MB inflated and split (side 0.76 + text deltas 4.4)
  against 13.0 MB of raw section patches.

  That is 4.8x (rankflate) and 8.6x (exact encoder), with no disassembler; Courgette on `.text` would take about 70 KB more
  from the 1 MB.

## Next, in order

1. An ELF analyzer: sections to a `splice@1`, and `SHF_COMPRESSED` sections through the existing
   deflate analysis (rankflate, all 7 sections here, ahead of preflate) now; a Go-encoder op (`goflate@1`, one
   frozen encoder per Go release that changed it) takes the rest with no corrections. The
   whole-binary delta this replaces is 8.6x worse on Go binaries; check other toolchains' output
   (gcc/clang `-gz`, zlib-compressed, already `zlib@1`) the same way.
2. Re-measure branch encoding on the inflated, split sections: `.text` is then a quarter of a
   1 MB delta, Courgette's 1.2-1.4x of it about 70 KB. Not worth two frozen ops until the
   rest is gone; ADRP pairs, x86-64 and Mach-O are still untried.

## More normalization (`spike/normalize`)

Writing the values that move with the layout as differences from their neighbours (invertible,
size-preserving, on inflated sections), delta bytes:

| section | pair | plain | normalized |
|---|---|---|---|
| `.debug_addr` | patch | 24,583 | 552 (qword deltas) |
| `.symtab` | patch | 43,608 | 5,007 (`st_value` deltas) |
| `.gopclntab` | patch | 211,954 | 85,003 (functab and `_func` offset fields as deltas) |
| `.debug_addr`, `.symtab`, `.gopclntab` | minor | 45,671, 184,462, 1,981,577 | 15,504, 114,956, 1,720,018 |

`.debug_info`, through a walker that keeps each attribute's position and form
(`spike/normalize/dwarf.go`; `debug/dwarf` gives neither), writing the fixed-width address,
`sec_offset`, `strp` and `ref_addr`/`ref4` fields as differences from the previous value of the
same attribute (round trip checked):

| `.debug_info` | patch | minor |
|---|---|---|
| plain | 348,253 | 1,807,745 |
| addresses only / offsets only / references only | 348,471 / 236,704 / 209,120 | 1,811,870 / 1,259,116 / 1,839,497 |
| all three | 31,363 | 1,278,583 |
| references relative to their DIE instead | 294,871 | 1,905,819 |

The three only help together (what is left of each is the other two). By bytes the fields are
`DW_AT_type` and `DW_AT_abstract_origin` as `ref_addr`, `DW_AT_location` and `DW_AT_ranges` as
`sec_offset`.

Tables of addresses and offsets normalize well when little changed (patch release) and little
when much did. Not tried: `.debug_line` and `.debug_frame` addresses, ADRP/ADD pairs in `.text`, pointers in `.data`.

On the patch pair that takes the stored total from ~1.8 MB to ~1.3 MB, of which rankflate's side
information (762 KB) is now more than half; the exact Go encoder (no side information) would
make it ~0.55 MB, `.text` 267 KB of it.

## Kernel modules (ARM32 `.ko`, uncompressed DWARF)

Two builds of some kernel modules: `.text` and its relocations are byte-identical, so the whole
delta is debug info. `bcmdhd.ko` (7.5 MB): patch 113.5 KB, `.debug_info` 110.7 KB. Every
differing `.debug_info` field is a `DW_AT_name` `strp` (80,048 of 140,472), and each points at
the same string at another offset in `.debug_str` (59 distinct shifts): the string table moved,
not the program.

| `.debug_info` delta | `bcmdhd.ko` | `vpu.ko` |
|---|---|---|
| plain | 110,670 | 38,279 |
| addresses, offsets, references as deltas | 110,670–128,603 | |
| `strp` as ordinal of first use, plus offset table | 62,841 (info 39) | 25,350 (info 35) |
| `strp` as string index in `.debug_str` | 57,431 | 14,616 |

String index needs `.debug_str` to decode and no table; its residue is the index shift after
each inserted string. About 55 KB (bcmdhd) and 24 KB (vpu) saved per module pair.

## 32-bit ARM kernel (`-raw32`)

Two builds of one 23.6 MB inflated ARM kernel (3.18, four months apart), the whole file read as
code. Plain `hdiffpatch` delta 789,521 bytes.

| branches encoded | sites | adjusted (context) | |
|---|---|---|---|
| B, BL, BLX with any condition | 490,119 | 941,198 | 0.84x: one data word in eight matches |
| B, BL, always executed | 244,445 | 648,020 | 1.22x |
| the same, within 4 KiB left raw | 158,640 | 659,833 | 1.20x |

Limiting the region to the first 10 MB (the code) gives the same 648,306; to 6 MB, 735,309. The
saving is ~140 KB (18%) of a 23.6 MB object, a 6.8 MB compressed stream. Not tried: the symbol
table's addresses (delta-coded, as `.gopclntab`), literal pools, Thumb.
