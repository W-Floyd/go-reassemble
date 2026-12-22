# smali-style DEX disassembly

Can a DEX file be split into readable smali-like text and a residue that rebuild it byte for
byte, and does that text delta better than the file?

`go run ./spike/smali check DEX...`, `dis DEX OUTDIR`, `delta OLD NEW`. The text has every
class, field and method (access flags, super, interfaces, source), and each code item's
instructions with pool indices written as strings, types, field and method references, and
branch targets as labels numbered per method. The residue is the file with every code item's
instructions, the checksum and the signature zeroed. Assembling walks the text's method bodies
in class_def order into the residue's code items, then recomputes signature and checksum.

Differences from smali: registers are `vN` (no `pN`), alignment `nop`s are explicit, payloads
sit where they are in the code, call sites and method handles are `call_site@N` /
`method_handle@N`, annotations, debug info, try/catch and static values stay in the residue
(not in the text). An instruction that does not decode and re-encode exactly is written as
`.word`s; a method whose text does not assemble back to its own units is written all as
`.word`s (counted as raw).

## Readability (`-readable`, or `Options` one by one)

Off by default: the plain text is what pairing and the size measurements use. On, it reads
as baksmali's: `pN` parameters, labels named by kind and numbered in hex (`:cond_a`,
`:pswitch_data_0`, `:try_start_0`), `.catch`/`.catchall` from try items, `.line` from debug
info (a position inside an instruction goes before the next, as baksmali places it), `L` on
`const-wide`, array data signed with `t`/`s`/`L`, strings Java-escaped (`\'`, `\uXXXX`), one
file per class (`dis -per-class`, suffixed where names differ only in case). Everything added
is rendered from the residue and skipped on assembly, so every option, alone or all together,
still rebuilds every release exact, also through the files (`dis` then `asm`).

Against apktool's baksmali on release D, after setting aside lines neither writes the same way
by design (method and field declarations carry their class here; `.registers` not `.locals`):
the `.catch` (2460), `.catchall` (3576), `.line` (1,203,960) and `p0` counts match, and of
748,722 instruction, label and payload lines all but 73 are identical, those 73 all annotation
contents. Not written: annotations, `.param` and `.local` names, static field values,
baksmali's float/double comments on constants. Readable text is 48 MB against plain 31 MB;
disassembly takes 1.1 s against 0.7 s.

## Exactness

Four releases of one obfuscated app's `classes.dex` (4.8-6.7 MB, 25k-51k code items): all
rebuild exact, no method falls back to raw words. Disassembly ~0.6 s, assembly ~0.35 s; the text
is 6.2-6.5x the file (31-41 MB).

## Deltas (hdiffpatch)

Releases A-D; A -> B is a major version (A has 9779 classes, B 4810). Bytes:

| | A -> B | B -> C | C -> D |
|---|---|---|---|
| new file alone | 2,303,571 | 2,298,558 | 2,313,945 |
| file delta | 2,095,953 | 1,116,073 | 1,394,227 |
| residue + text | 4,089,462 (0.51x) | 1,358,339 (0.82x) | 2,004,979 (0.70x) |
| residue + text, adjusted, + rename table | 4,050,707 (0.52x) | 1,149,550 (0.97x) | 1,897,833 (0.73x) |
| residue + program, adjusted, + index table | **2,255,167 (0.93x)** | **874,970 (1.28x)** | **1,227,165 (1.14x)** |
| of which residue | 798,527 | 585,805 | 637,088 |
| of which program (unadjusted) | 1,419,132 (1,465,600) | 247,197 (617,534) | 544,176 (862,980) |
| classes paired, of new | 1263 of 4810 | 4210 of 4811 | 3580 of 4854 |
| members paired, of new | 4049 of 44604 | 39531 of 44276 | 31488 of 44541 |

Every adjusted form is checked: the adjusted text with its rename table assembles to the new
file byte for byte, and the program with its index table rebuilds every code item.

**Adjustment** (`match.go`), after Courgette and Zucchini: every defined class starts unnamed
(`L?;`, its members `?`); classes whose structure (access, super, interfaces, field types,
method protos, method bodies, all written with the current names) is unique on both sides pair,
take a shared token, and the rest are fingerprinted again with those tokens, until nothing
pairs; then the same without bodies, then by the strings their code loads. Names longer than 3
characters present in both pair first. Members pair inside paired classes: by signature and
body, by signature and name, by signature, then in order. Pairing takes 1-7 s per pair.

- **Text**: the new text is written with the old names (paired classes and members), with
  fresh names where a name would then read as two things; the table of renames goes with it.
  Text is sorted by the names as written, and assembly places each body by its method's name.
- **Program**: Courgette's encoded form. Code items in order of their method's adjusted index,
  each instruction's units with its pool indices zeroed, followed by the indices as 32-bit
  words; a pool entry (string, type, proto, field, method) that reads the same, renamed, as
  one of the old file's takes the old index, the rest number on from the old pool's end. The
  index table (each new index's adjusted index, zigzag varints of the steps) inverts it.

## Findings

- **Exact rebuild is cheap.** Dalvik's encoding is regular (fixed width per opcode, the width
  in the opcode's name), so text with the opcode name kept chooses every encoding itself; no
  layout decision is left to an assembler. The residue holds everything else.
- **Text deltas worse than the file, adjusted or not.** Most names churn: of C -> D's 3580
  paired classes 1045 keep their name. Adjustment brings 83% of D's text lines into C's text
  (75% before), but text spends ~6x the file's bytes on every line still different. Sorting the
  text by name made no difference.
- **The adjusted program beats the file delta on minor releases**, 1.14-1.28x, and adjustment
  is most of that: it shrinks the instruction delta 1.6-2.5x (617 -> 247 KB, 863 -> 544 KB).
  Interleaving indices with their instruction beat appending them as a separate stream
  (Courgette's layout) by 1-9%. On the major pair pairing fails (26% of classes) and the split
  costs more than adjustment saves (0.93x).
- **The residue is now the larger part** (586-799 KB of 0.87-2.26 MB): id tables, class data,
  string data, annotations and debug info, full of the same indices, unadjusted. Splitting
  alone costs ~8% (residue + unadjusted program against the file delta). Adjusting the
  residue's indices too (class_data's method and field deltas, debug info, annotations) is
  the next lever.
- **Pairing quality is the other**: on C -> D 1274 new classes and 13k members stay unpaired.
  Fuzzy matching (similar, not equal, fingerprints) is not done.
- **For analysis the text already works**: greppable for strings, call sites and field use,
  and an analyzer could read it (or the parsed `dex`) without an exact-rebuild concern. The
  pairing doubles as a release-to-release class map for obfuscated code.
