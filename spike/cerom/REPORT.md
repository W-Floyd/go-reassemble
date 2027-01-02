# Windows CE ROM images

Can a boot partition that holds Windows CE ROMs (`.nb0`: "ECEC" at 0x40) be split into the ROMs'
files, and can what a ROM compresses be rebuilt to the byte?

**Yes, both**, and both are built: `analyze/cerom`, `analyze/imxboot`, `analyze/celzx` and `celzx@1`.
The spike's code became them.

## The op

Each 4 KiB of text is an LZX stream of its own, compressed as the ROM's tool does by
[go-lzx](https://github.com/W-Floyd/go-lzx). All 2,128 compressed files and sections of 12 ROMs
(11,072 blocks, 42,853,315 bytes of text) come out the same, so the recipe is the text alone.

The spike's own encoder predicted all but the choice of matches, and needed a record of it, 6.2% of
the compressed bytes. The sizes below are of that version.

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

So the op saves little: it opens the files, now at no cost. Most of the ROM is not
compressed: 28.8 MB of sections, to 0.8, and 2.8 MB of files, to 0.8.

## Limits

- One encoder seen, in one build. Others (older releases, 1 KiB blocks, another window) are refused
  by the proof at ingest, and stay as they are.
- About 6 MB/s of text, 3 MB/s of what it is compressed to, to build on one core.
- Parts of up to `MaxInline` (4 KiB) stay in the recipe's residue, compressed and not listed: 410 of
  the 470 distinct compressed ones, a quarter of their bytes.
- `cerom-scan` reads every file of 1 MiB or more that no one else takes, unless it starts as random
  bytes do.
- `imxboot` has seen one real image. Tables with a DCD and no plugin are tested on made up ones only;
  a signature after the code (CSF) is left in `bootloader.bin`.
- Not read: `B000FF` images, ROMs of several regions, and what an older ROM left after this one.
