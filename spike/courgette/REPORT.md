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

Pairs: `cmd/compile` built for linux/arm64 by Go toolchains (35 MB, 11.5 MB of `.text`, 322k
sites, 82k labels). Delta bytes:

| pair | binaries | `.text` alone | `.text`, ranked labels | `.text`, adjusted |
|---|---|---|---|---|
| 1.27.3 -> 1.27.4 (patch) | 8,647,259 | 266,382 | 276,454 (0.96x) | 195,574 (1.36x) |
| 1.26.5 -> 1.27.4 (minor) | 13,256,750 | 2,257,757 | 2,181,778 (1.03x) | 1,951,678 (1.16x) |

(1.27.2 builds the same bytes as 1.27.3.) Whole binaries encoded: 1.01x and 1.02x.

## Findings

- **Numbering by address rank gains nothing**: an insertion shifts every later index. Only the
  adjusted numbering helps, and only where alignment holds: 99.7% of new labels paired on the
  patch pair, 46% across a minor release.
- **Branches are 1.2-1.4x of `.text`**, not an order of magnitude: what remains is mostly
  ADRP page/offset pairs and data addresses (not touched), and real code changes.
- **The larger effect is not Courgette**: delta of each ELF section against the same-named old
  one sums to 0.93 MB (`.text` 266 KB, `.gopclntab` 214 KB, `.debug_info` 349 KB) against
  8.65 MB for the whole binary through the same `hdiffpatch.Diff`. Cause not yet found (the
  section order and gaps do not change; 9.85 of 11.45 MB of `.text` differs in place, since a
  small early insertion shifts the rest). An ELF analyzer cutting sections into a `splice@1`
  would let pack delta each against its counterpart.

## Next, in order

1. Find why the whole-file delta is 9x the sum of the sections' (match score, dictionary, or
   cover search losing across shifts); if a section split recovers it, that precedes any
   disassembler. Re-measure Courgette against the split baseline.
2. If branches stay 1.3x of `.text` (about 70 KB of a 1 MB delta here), Courgette on B/BL
   alone is not worth two frozen ops. ADRP pairs and x86-64 `E8`/`E9`/RIP-relative need an
   instruction-length decoder; measure those before deciding.
3. Mach-O (the plan's ruby example) needs its own parser.
