# Windows CE ROM images

Can a boot partition that holds Windows CE ROMs (`.nb0`: "ECEC" at 0x40) be split into the ROMs'
files, and can what a ROM compresses be rebuilt to the byte?

**Yes, both**, and both are built: `analyze/cerom`, `analyze/imxboot`, `analyze/celzx` and `celzx@1`.
The spike's code became them.

## The op

Each 4 KiB of text is an LZX stream of its own. One image's 1,207 distinct blocks (1,616,685 bytes,
3,823,601 of text) all rebuild. The encoder is predicted but for its choice of matches:

- code lengths: ar002's `maketree` (public domain), ties included, for every one of them;
- the tables' run lengths: each run ends one short, unless it is over the longest there is;
- one LZX block to a stream; x86 calls translated, for a file size of 12,000,000, on ARM too.

The record has the rest: literal or match, how much shorter than the longest match, which of those
as long, and the block's type, range coded. Stored blocks are in it whole. It takes 100,402 bytes,
6.2% of the compressed.

## One 146.8 MB image, two ROMs of 32.6 MB, the same

| | stored |
|---|---|
| as it is | 49,172,253 |
| split, and compressed parts opened | 36,027,109 |
| and what is between the ROMs carved, as built | 36,677,287 |

zstd of the compressed parts alone, best level of the Go encoder:

| | each | joined |
|---|---|---|
| as they are | 1,606,163 | 1,582,478 |
| text + records | 1,675,252 | 1,535,824 |

So the op saves nothing of note: it opens the files at next to no cost. Most of the ROM is not
compressed: 28.8 MB of sections, to 0.8, and 2.8 MB of files, to 0.8.

## Limits

- One encoder seen, in one build. Others (older releases, 1 KiB blocks, another window) are refused
  by the proof at ingest, and stay as they are.
- 4.8 MB/s of text, split and proved. Predicting the matches too would shrink the record by 100 KB a
  ROM at most, and be a new op version.
- Parts of up to `MaxInline` (4 KiB) stay in the recipe's residue, compressed and not listed: 410 of
  the 470 distinct compressed ones, a quarter of their bytes.
- `cerom-scan` reads every file of 1 MiB or more that no one else takes, unless it starts as random
  bytes do.
- `imxboot` has seen one real image. Tables with a DCD and no plugin are tested on made up ones only;
  a signature after the code (CSF) is left in `bootloader.bin`.
- Not read: `B000FF` images, ROMs of several regions, and what an older ROM left after this one.
