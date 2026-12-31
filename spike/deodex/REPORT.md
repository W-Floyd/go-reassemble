# ODEX back to DEX

Can the DEX file in an ODEX file (Dalvik's, `dey\n036`) be turned back into the one it was made
from, byte for byte, without that one?

`go run ./spike/deodex [-search] [-v] [-o OUT] DIR`, where DIR has one release's ODEX files, its
framework's among them.

**Yes for about 80% of files, half of the bytes.** The rest come out as valid DEX that is not
proven to be the original.

| | exact, picking rules alone | exact, with `-search` | bytes exact |
|---|---|---|---|
| release A, 124 files, 102 MB | 79 | 99 | 49% |
| release B, 124 files, 102 MB | 79 | 99 | 49% |
| another package, 112 files, 101 MB | 71 | 89 | 51% |

The rules were tuned on release B. A and B share most of their files, and the third package shares
the platform, so none is an independent sample. All three are one Android 4.x platform.

Picking takes 1-2 s a release, the search about 20 s on 16 cores. `dexdump` parses every output of
B and the third package, exact or not, and finds no opcode that is only ODEX's.

## What proves it

- **SHA-1.** dexopt leaves the original's in the DEX header.
- **CRC-32.** The dependency block has the one the package had for `classes.dex`. Every exact file
  matches it as well.
- **Not the Adler-32:** dexopt makes that the changed file's.
- **Class path.** Each ODEX file lists the boot class path it was made against by those SHA-1s, so
  the right files are found by content.

## What dexopt changes

- Two access flags of each class (`0x30000`): cleared.
- `iget/iput-*-quick`, `invoke-virtual/super-quick`: a byte offset or a vtable index in place of
  the field or method.
- `execute-inline`: an index into a fixed table.
- `*-volatile`, `return-void-barrier`, `invoke-object-init/range`: one original each.
- `throw-verification-error` loses the original instruction. No file here has it; one that does
  could not be exact.

## Method

1. Lay out every class as Dalvik does (field offsets, vtables, interface methods it lacks). Of
   2.49M instructions in release B, none was without a candidate. The rule on package-private
   overrides (`-pkg`) made no difference to how many files were exact.
2. Infer register types through each method. 88% of instructions then have one candidate.
3. For the rest pick, in order: the type debug info declares, the receiver's own type, the
   nearest class above it. Then fit all uses of one variable to one declared type, and never leave
   a method id unused, as a compiler lists only what is referred to.
4. `-search`: try other picks in combination, the likeliest deepest. The CRC-32 is linear and the
   Adler-32 it covers is a sum, so each combination takes a few operations, and the SHA-1 checks
   what matches.

## What is left

25 files of release B, mostly large (0.2-9.6 MB), the core and main framework files among them. How
many picks are wrong in each is not known: more than the search reaches. What the search did fix:

- **A receiver known only to be null**, as in the clean-up path of `x = null; try { x = ... }`: any
  class with a fitting method at that vtable index is possible.
- **A variable declared wider than what is put in it**:
  `OutputStream out = new FileOutputStream(f); out.close()`. The names differ, the call does not.

Such a wrong pick of the second kind names a class above or below the right one and calls the same
method. One of the first kind can name an unrelated class, on a path where the receiver is null.

Not tried: carrying the answers in an exact file over to the same library code in others (the same
two support library methods were wrong in 8 files), and between releases.

## Use

Not for space: exact DEX dedups 1.4% better than the optimized DEX, and deltas between releases
would be about 2% smaller. It is for getting usable DEX out.
