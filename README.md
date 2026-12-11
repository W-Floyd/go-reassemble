# Warning!

This is LLM generated.
That being said, I still think others might find it interesting, so here it is.

Caveat emptor.

# go-reassemble

Store archive packages as the content they hold, once, and rebuild each original file
byte-exact when it is asked for.

A archive archive keeps many releases of the same software, and most of their bytes are
the same files. They rarely look the same on disk, because each release wraps them anew:
encrypted, zipped with deflate, inside an ext4 image. Two releases that share most of
their files share almost none of their packed bytes. Decomposing each container down to
its files, storing every distinct file once, and keeping only a small recipe for putting
the container back together lets those files be shared. Each rebuild is checked against
the original's SHA-256.

## Layers

A recipe is a tree. Each container is rebuilt from its children by one of:

| Layer | Rebuilt by | Status |
| --- | --- | --- |
| filesystem image (ext4, any block-aligned) | `BlockMap`: zeros overlaid with runs of the files' blocks, then a delta for metadata | working |
| tar, zip (stored members) | literal header spans plus references to members | planned |
| deflate (zip members, gzip) | [preflate](https://github.com/microsoft/preflate-rs), run as a helper process | planned |
| encryption | the same cipher, with the IV, salt or nonce kept in the recipe | planned |

## Block maps

`Map` hashes every 4 KiB block of an image and of its files, and records where each file's
blocks sit as runs. It parses nothing, so it works for any filesystem that stores file data
block-aligned. `Build` streams the image back: zeros, then each run copied from its file.
What no file holds (superblocks, inodes, directories) comes out as zeros, and a delta from
that rebuild to the original (`ZstdPatch`, or xdelta3) supplies it.

```
reassemble map image.img files/ image.map.json
reassemble build image.map.json files/ rebuilt.img
zstd -19 --long=31 --patch-from=rebuilt.img image.img -o image.delta.zst
```

On two 1 GiB ext4 images from a device update (22,000 files, 680 MB of data each),
the rebuild matched the original SHA-256 on both. Each cost about 130 KB of map (zstd)
plus 0.7–0.9 MB of delta, a tenth of a percent of the image. The map took 3.6 s and the
build under a second.

zstd's window is at most 2 GiB, so `ZstdPatch` cannot match against a larger rebuild in
full. Larger images need splitting, or xdelta3 with a source window as large as the image.

## Not yet known

- Images whose free space is not zeroed. Their leftover data has no file to come from,
  so it goes into the delta, which could then grow far past a percent.
- How the layers compose into a recipe format, and whether casync's `.caibx` (via
  [desync](https://github.com/folbricht/desync)) should be the format for the layout layers.
- Serving a byte range without rebuilding from the start, for resumable downloads.
