# Warning!

This is LLM generated.
That being said, I still think others might find it interesting, so here it is.

Caveat emptor.

# go-reassemble

Store files as the content they hold, once, and rebuild each original byte-exact when it
is asked for.

An archive of related files (software releases, package versions, disk images) holds the
same content many times over, but rarely in the same bytes: each release wraps it anew,
compressed, packed, inside a filesystem image. Decomposing each container down to what it
holds, storing every distinct piece once by its hash (BLAKE3, or SHA-256), and keeping a small verified recipe for
putting the container back together lets that content be shared. The design is in
[docs/plan.md](docs/plan.md).

## Status

| Layer | Rebuilt by | Status |
| --- | --- | --- |
| tar, cpio (newc), zip | `splice@1`: ranges of the members, plus the container's own headers | working |
| newc cpio archives partway into a file no other analyzer takes, such as a RAM disk after a bare-metal image's code | `splice@1`: each archive, decomposed in turn, and the bytes around them | working (found by reading the file through; not in a file that starts with an archive, or as random bytes, encrypted or densely compressed) |
| QCDT device-tree tables (a `dt` partition, or a boot image's) | `splice@1`: each device tree once, however many boards share it, and the table | working |
| flattened device trees (`.dtb`, version 17) | `dtb@1`: the source, compiled again as `dtc` lays it out, its references to nodes by label where the tree says what they are | working (not FIT images, nor several trees one after another) |
| split zips (`.z01`, `.z02`, …, `.zip`) | joined by `rescan`, or by `Archive.Join` in the order given; each part is then a range of the joined file | working (stored, deflated; to 4,096 parts; not encrypted) |
| boot images (`ANDROID!`, v0–v4; `VNDRBOOT`, v3–v4, each ramdisk of its table), ARM zImage | `splice@1`: the sections, and the zImage's stub around its gzip stream | working |
| U-Boot legacy images (uImage) | `splice@1`: the header, and the payload, decomposed in turn (a multi-file image's is one payload) | working |
| signed boot images (`BOOT_IMAGE!` and `GSHV` headers) | `splice@1`: the headers, and the payload, decomposed in turn | working |
| packages of partition images (`SINGLE_N_LONELY`) | `splice@1`: the files, decomposed in turn, and their headers and padding | working |
| VDEX files (versions 019, 021 and 027) | `splice@1`: the DEX files, the same as their package's, and the header and what the verifier and class lookup keep; `cdex@1` (`cdex@2` for 019 and 021) for compact DEX, made again from the package's DEX files | working (not DEX past 041, nor 019 and 021 of DEX files that are not compact, nor files whose DEX files had a layout that is not known, which stay whole) |
| LZ4 frames | `lz4@1`: compressed again as the release of the LZ4 library that wrote them did, found by trying them (go-lz4) | working (independent blocks, and legacy frames; not linked blocks, dictionaries, or a legacy frame with its size after it, as in kernels) |
| `.xz` files | `xz@1`: compressed again as the release of liblzma that wrote them did, found by trying them (go-lzma) | working (to 512 MiB unpacked; not by other encoders, such as 7-Zip's) |
| `.zst` files | `zstd@2`: compressed again as the release of zstd that wrote them did, from 1.3.8 on, found by trying them (go-zstd), ranges by the job; `zstd@1` if there is only one | working (to 512 MiB unpacked, levels -10 to 22, `--long`, skippable frames; not with a dictionary, `--rsyncable` or settings set one by one, nor by other encoders, such as Go's) |
| arm64 Linux kernels (`Image`) with files in them | `splice@1`: the configuration (`CONFIG_IKCONFIG`), the archive of headers (`CONFIG_IKHEADERS`), unpacked to a tar that stays whole, other `.xz` streams, decomposed in turn, and the code around them | working (not compressed; to 256 MiB) |
| EFD update packages of partition images (version 5) | `splice@1`: each image's LZMA stream, an `lzma@1` of the image, decomposed in turn, as liblzma compresses it; the rest as it is | working (sections that write an image whole; not those of other kinds, nor the bytes of no known meaning between them, a third of a package) |
| ext2, ext3 and ext4 images | `blockmap@1`: the files' blocks, and every other non-zero block from one metadata object | working |
| FAT12, FAT16, FAT32 and exFAT images | `blockmap@1`: the files' clusters, and every other sector that is not zeros, what free clusters still hold included, from one metadata object | working (one inconsistent file leaves the image whole) |
| partclone images (format 0001) | `partclone@1`: the filesystem image, unstored blocks zero, decomposed in turn; the head and bitmap kept, checksums recomputed | working |
| Android sparse images | `splice@1`: the raw image they expand to, decomposed in turn, and the chunk headers; a part of a split image gives only its own span, and `rescan` lays those of one container out as the image | working |
| Android `super` partition images | `splice@1`: each logical partition, its extents in order, decomposed in turn, and the metadata and what no partition holds | working (on one block device) |
| UBI images (raw NAND) | `splice@1`: each volume, its eraseblocks in order, decomposed in turn, and the headers and free blocks | working |
| UBIFS image | `lzoblocks@2`: the files, their blocks compressed again by LZO as `mkfs.ubifs` and the kernel do, and the rest in one metadata object | working (zlib and zstd blocks, and a few of kernels up to 3.8, are read, but kept twice; not encrypted) |
| squashfs image (4.0, zlib or zstd) | `zlibblocks@1`, `zstdblocks@1`: the files, their blocks compressed again as `mksquashfs` does, by the release of zstd that made them, found by trying them (go-squashfs), and the rest in one metadata object | working (not other compressors or versions; a block another strategy or encoder made is read, but kept twice) |
| EROFS image (LZ4, or not compressed) | `lz4blocks@1`: the files, their blocks compressed again as `mkfs.erofs` does, and the rest in one metadata object | working (not other compressors, nor images with files' ends packed together or in their inodes, blocks deduplicated, or made for Linux before 5.3; a block another encoder made is read, but kept twice) |
| filesystem images with dm-verity's data after them, as Android Verified Boot appends it | `verity@1`: the image, decomposed in turn; its hash tree and error correction computed again, the rest (vbmeta, footer) as it is | working (ext4, EROFS and squashfs images; SHA-256 over 4 KiB blocks, FEC of 2 roots or none) |
| Disk images partitioned by an MBR or a GPT | `splice@1`: each partition, an MBR's logical ones too, decomposed in turn, the tables, and over 64 KiB that is in no partition as an object of its own | working (an MBR's in 512-byte sectors, a GPT's in those or 4096-byte ones, from the backup if the primary is damaged) |
| Windows CE ROM images (`.nb0`), alone or at the sectors of a partition's or flash's image | `splice@1`: the files and the modules' sections, decomposed in turn, and the rest; `celzx@1` for what is compressed: its plain text, compressed again | working (to 256 MiB; what takes 4 KiB or less stays in the recipe, and modules are not made PE files again; not `B000FF` images) |
| What an i.MX boot ROM loads from a disk | `splice@1`: the bootloader, the plugin that runs before it, if any, and what follows, decomposed in turn, and the tables that say where they are | working (a bootloader's signature stays with it) |
| Update files of a disk's partitions and the program that writes them | `splice@1`: the disk, put back as its table has it and decomposed in turn, the program, the header (decrypted by `aerithhdr@1`, given its passwords), and the 544 bytes after each partition | working (partitions by an MBR at 6 KiB, each where the one before ends) |
| Recorded voices of speech synthesizers (`RIF4`) | `splice@1`: the speech, an `adpcm5@1` of a WAV file any player plays, itself an `adpcm5-wav@1` of its codes, which are what is stored; the rest as it is | working (5-bit ADPCM; other codecs, whose speech cannot be encoded again from what it decodes to, stay whole) |
| QNX FFS3 (f3s) flash filesystem image | `splice@1`: the files, each its extents in order, decomposed in turn, and the rest in one metadata object | working (version 3.0, big-endian; not images with superseded extents) |
| update files of tagged records (`Key=Value;` tags, each before its data) | `splice@1`: each file whole, however many records carry it, decomposed in turn, and the records' headers and tags | working |
| other block-aligned filesystem images | `blockmap@1` and an `hdiffpatch@1` delta | op working; analyzer planned |
| gzip, deflated zip members | `preflate@1`: preflate-rs, statically linked; `inflate@1` the other way | working |
| gzip of several members | `splice@1` of the members; what they decode to end to end, as `gunzip` gives it, is a view by `members@1`, decomposed in turn | working (to 4,096 members; not if a checksum is wrong or the last is cut short) |
| Linux kernel modules (`.ko`) | kept whole; each data symbol of 16 KiB or more, such as an image the driver loads into a device, is a view, `module.symbol`, by `splice@1` | working (not compressed sections) |
| files of zlib streams back to back | `splice@1` of each stream's 2-byte header and Adler-32 around its deflate stream, decomposed as gzip's | working |
| `HAFZ` files: one file, compressed a block at a time by zlib behind an index of the blocks | `zlibseq@1`: the file, decomposed in turn, its blocks compressed again, and the header and index | working (a block another encoder made is kept twice) |
| files of zlib streams among other bytes, such as map tiles | `zlibseq@1`: the streams, found by a scan, as their plain text, for releases to be deltas of each other; the rest as it is | working (streams that inflate past 64x are left whole; a 1 MiB range takes 18-40 ms) |
| deltas between similar files | `hdiffpatch@1` (HDiffPatch, vendored C/C++), against the same path in other releases or similar content anywhere (MinHash band index), made by `pack` | working |
| AES-encrypted members | `aes-cbc@1`: key and IV kept in the recipe, found in a `--secrets` directory | working (CBC, ECB, IV in front) |
| AES-CTR containers | `aes-ctr@1`: key, IV and counter offset kept in the recipe; the container's head and tail are its frame input | op only: an embedder's analyzer finds the key |
| zip members under the traditional cipher | `zipcrypto@1`: password kept in the recipe, from a `--secrets` password list, a yymmdd date, or an opt-in `--search` | working (stored, deflated); WinZip AES not yet |

A deflate stream is decomposed into its content and preflate's corrections when those are
under a quarter of the stream; otherwise it is kept as it is. Blobs are compressed at rest
in zstd's seekable format, so they can still be read at random, and `zstd -d` reads them;
ingest writes a new object in that form as it reads it, so storing it costs one write.

What each built-in op, analyzer, differ and store supports (range reads, streaming, views,
several cores) is in [docs/capabilities.md](docs/capabilities.md), generated from the code.

## Build

> [!WARNING]
> This needs cgo, and native libraries that `go generate` builds first: `go install
> github.com/W-Floyd/go-reassemble/cmd/reassemble@latest` fails (`undefined: libSum`), and
> so does `CGO_ENABLED=0`. Build from a clone as below.

As a library, `analyze/deflate`, `analyze/gzip` and `analyze/zlibstream` do build with
`CGO_ENABLED=0`, `builtin` not: register them, `ops/splice` and `ops/rankflate` yourself.
Deflate streams under 64 MiB (`deflate.SetRankflateFrom`) then stay opaque; lower it to take
them, at 50-340 ms each. A store written with cgo may hold recipes such a build lacks the op
for: call `Archive.CheckOps` on opening one.

Commits are gofmt-checked by `.githooks/pre-commit`; enable it once per clone with
`git config core.hooksPath .githooks`.

preflate-rs is Rust, linked into the Go binary through cgo, so building needs cgo, rustup
(`ops/preflate/ffi/rust-toolchain` pins the version), and on macOS Homebrew's `llvm` (to
strip bitcode Go refuses to link). HDiffPatch and zstd are vendored C and C++ that cgo
compiles itself, with the C and C++ compilers (`CC`, `CXX`). HDiffPatch links LLVM's OpenMP
runtime, built from source: that needs git, cmake, ninja and python3, and the first build
fetches the LLVM sources (cached under `~/.cache/reassemble`):

```
go generate ./ops/preflate ./internal/hdiffpatch
go build ./cmd/reassemble
```

`scripts/dist.sh` cross-builds release binaries, `dist/reassemble-<os>-<arch>`, from any
machine with rustup, Homebrew's `llvm` on macOS, and [zig](https://ziglang.org) for
Linux targets (`zig cc` and `zig c++`, which brings a static libc++). Linux binaries are
static (musl), so they run on any distribution; macOS
targets need a Mac:

```
scripts/dist.sh linux/amd64 linux/arm64 darwin/amd64 darwin/arm64
```

The Dockerfile runs the same script with everything installed, and runs the Linux tests
as the target, emulated where it is not the host's:

```
docker buildx build --platform linux/amd64 --target export -o dist \
  --build-arg VERSION=$(git describe --tags --always --dirty) .        # dist/reassemble
docker buildx build --platform linux/amd64 --target test .
```

## Use

```
reassemble --store DIR init                    # --hash sha256 names objects by SHA-256, not BLAKE3
reassemble --store DIR ingest --ref releases/v1 release-v1.tar
                                               # --ref names a root; --no-ref stores one without
reassemble --store DIR get -o out.tar releases/v1
reassemble --store DIR get md5:7e1a…          # any object, by its hash or an alias
reassemble --store DIR lookup crc32:cbf43926@9 # every object with a digest (and size)
reassemble --store DIR aliases                 # take the alias kinds objects lack
reassemble --store DIR verify --all
reassemble --store DIR doctor                  # objects nothing stored builds, by the index and blobs' sizes;
                                               # restore brings back what was deleted; else ingest a
                                               # file that holds one again
reassemble --store DIR rescan                  # decompose what older versions stored whole, and join files
                                               # stored cut into parts (x.db, x.001; x.001, x.002;
                                               # x.z01, x.zip; an archive's
                                               # x_sparsechunk.0, .1) or held in a gzip of several members
reassemble --store DIR rescan --redo aes       # re-propose what an analyzer decomposed, in its current form
reassemble --store DIR rescan --redo deflate --redo-op rankflate@1 --redo-min-side 1
                                               # streams rankflate stored at 1% or more, if now smaller;
                                               # older builds may then be unable to read them
reassemble --store DIR pack                    # delta blobs against other releases' files
reassemble --store DIR ref --delete releases/v1 # gc keeps what it named for 30 days (Store.Retention);
                                               # ref --history: every ref moved or deleted, and from what
reassemble --store DIR gc --dry-run            # what no ref reaches, and would go to trash
reassemble --store DIR gc --prune-recipes      # move it there, after dropping redundant recipes
reassemble --store DIR gc --prune-superseded   # or those a newer analyzer version replaced, and deltas of what rescan has decomposed since
reassemble --store DIR trash                   # what was deleted, when and why; --retention 720h sets how long it is kept
reassemble --store DIR restore releases/v1     # bring a deleted object back, with what it is built from; its ref is yours to set
reassemble --store DIR restore --since 2h      # or all that was deleted since
reassemble --store DIR purge --dry-run         # what has been in trash for longer than that, and would be destroyed
reassemble --store DIR purge                   # destroy it, once all is found to build without it
reassemble --store DIR purge --older-than 0s   # all that is in trash, however lately deleted
reassemble --store DIR cache                   # copies kept of what is slow to rebuild (LZMA streams), and why
reassemble --store DIR cache pin releases/v1   # make those v1 wants, and never evict them; warm: make, unpin: let go
reassemble --store DIR export -o x.bundle releases/v1 releases/v2
                                               # all that builds them, once, in one file
reassemble unbundle -o OUT x.bundle            # rebuild them from it, with no store
reassemble --store DIR recipe releases/v1
reassemble --store DIR serve                   # browse it at http://127.0.0.1:8080 (development)
reassemble --store DIR mount --http 127.0.0.1:8080 FOLDER
                                               # the refs as a folder: files dropped in are decomposed
```

`mount` serves the refs as a folder, by FUSE, that can be written to: a file dropped in is readable at once,
is ingested, checked and packed in the background, and deleting it deletes its ref. `--http` serves a
page to watch and steer it, `--http-readonly` one that only browses. How it works, and what it
does not do, is in [docs/mount.md](docs/mount.md). It has been run on Linux; on macOS, with macFUSE, it is
untried.

Several processes can use one store at once: an ingest, a server reading, a pack or GC.
Writes commit every second and wait their turn for the write lock (up to 10 minutes) rather
than fail. GC keeps what work in progress has pinned in the store: an ingest's objects until
it ends and for 10 minutes after (`WithPinLinger`), time to set its ref, and objects open
for reading. A reader whose plan names a blob that pack or compact has since replaced goes
on through the recipe that replaced it. An archive renews its pins until `Close`; pins it
leaves expire on their own, or at once with `ReleasePins` once the refs are set.

Only `purge` deletes bytes or recipes for good, and only you run it: gc, pack and rescan move them to trash, in the
store, where no read finds them, and `stats` says what they take. The one exception is the
copy an ingest keeps of an object until its recipe has rebuilt it exactly. `sweep` destroys files
under `blobs/` the store has no record of, left by a process that died, whose objects build
without them (`stats` counts them; try `--dry-run`). `restore` checks
each copy against its hash before it stores it, and takes an earlier one if it is damaged.
What it brings back that no ref reaches it lists: name it with `ref`, or the next gc deletes
it again. Aliases of a collected object are not kept: take them again with `aliases`.

`purge` destroys what has been in trash for longer than the retention (30 days). Every object with
something to purge that a ref reaches, or did within the retention, must first build without it by the store's index: by
recipes proven before, from files that are there and of the size they were. If one does not, purge
stops, keeps the rest, and says which refs reach that object and how to restore it. It trusts the disk
to keep bytes as written, as RAID with scrubbing does; `--rebuild` does not, and rebuilds each object with
something to purge from the disk first, and checks its hash, reading as much as those are long. It can
be interrupted, and goes on from there when run again. A ref's object is thus safe for
two retentions after the ref is deleted: one before gc takes it, one in trash. When the disk
fills, move the store or add space; do not lower the retention to make room.

To put back an older copy of `store.db`, first stop every process that has the store open, and
remove `store.db-wal` and `store.db-shm`, which belong to the newer one and would corrupt it.
Then run `restore --missing`: files deleted since that copy was made are in `trash/`, not
where it says, and are moved back. `doctor` then lists what is still lost.

Encrypted members open with keys from a secrets directory: hex files, an IV's name having
the word `iv` (`image.dat` and `iv.dat`, or `v2_key.txt` and `v2_iv.txt`). An IV named like the key that
opens an object is taken for its own, unless another plainly decrypts the first block. Zip
passwords are listed one a line in files named with the word `password`, `passwd` or
`wordlist`; a yymmdd date (a common choice: a package's build date) is found without one. A password that opens a
member is also remembered in the store and reused on every other member and later file, so
one package's password opens its siblings for free. A key or password that opens something
is kept in its recipe, so building never needs the directory; new keys, and passwords found
along the way, open what was stored before with `rescan`:

```
reassemble --store DIR --secrets KEYS ingest --ref package package.tar
reassemble --store DIR --secrets KEYS rescan
```

A bundle carries objects to someone without the store: what they share is sent once, and
`--have` leaves out what can be cut or unpacked from files the receiver has, who then needs
only those files and this program. Two gzipped releases of an 11,975-file source tree, 32 MB
each, bundle to 29.6 MB, and the second for a receiver of the first to 1.4 MB (`tar | zstd -19
--long`: 61.2 MB; `zstd -19 --patch-from`: 29.7 MB). Run `pack` first, so that changed files
are sent as deltas; `import` adds a bundle to a store instead of rebuilding files:

```
reassemble --store DIR export -o up.bundle --have releases/v1 releases/v2
reassemble unbundle -o OUT --have release-v1.tar up.bundle
reassemble --store OTHER import up.bundle
```

A delta's base goes with it, though no file asked for. Recipes holding keys and passwords
stay behind, and what they decrypt is sent encrypted, as it was found, unless `--keys`.

Every recipe is built, or proven from the bytes it was made from, and checked against the
original's hash before it is stored, and every rebuild is checked again as it streams.

A store names objects by one hash, chosen at `init` and never changed: BLAKE3 by default,
which on CPUs without SHA instructions is several times SHA-256's speed, or SHA-256. Ingest
reads each object once, for that hash alone. Every other digest is an alias, taken by
`aliases`, many objects at once and each read once, or during `ingest --aliases` by alias
workers on cores it leaves idle, each object as soon as it is stored: SHA-256 (in a BLAKE3 store), SHA-1, MD5, SHA-512, git blob ids,
S3 multipart ETags for 8 and 16 MiB parts, Dropbox's content hash, and the checksums formats
record beside compressed data (CRC-32, Adler-32, XXH64, XXH32, CRC-64/XZ, CRC-32/BZIP2). Which
kinds a store takes is a setting (`init --aliases`, `aliases --kinds`). Aliases are computed
from bytes, never copied from a header; a lookup by a short checksum may name several
objects, and takes `@SIZE` to narrow them.

## Extending

Consumers register their own ops (which build bytes) and analyzers (which find how a file
is built) and ship their own command. A package of them exports one function
([examples/xorfile](examples/xorfile/xorfile.go) is a whole one):

```go
func Register(r *reassemble.Registry) error {
	return errors.Join(r.RegisterOp(Op{}), r.RegisterAnalyzer(Analyzer{}, 100))
}
```

and `scripts/build-cli.sh`, from a checkout of this repository, builds the command:

```
scripts/build-cli.sh --with example.com/ops@v1.2.0 -o mytool    # or =DIR for a checkout; repeatable
scripts/build-cli.sh --main ../mytool -o mytool                 # your own main package
```

`go install` cannot: cgo links Rust and C libraries that no commit holds, which the script
builds first, as `scripts/dist.sh` does and with the same tools (rustup, cmake, ninja,
python3; clang on macOS, zig for Linux). `--ref v0.3.0` builds with that release of
go-reassemble instead of the checkout, `--target linux/amd64` a static binary for elsewhere.

A main package of your own may also rename the command and add to it:

```go
func main() {
	reg := builtin.Registry()
	if err := ops.Register(reg); err != nil {
		log.Fatal(err)
	}
	cli.Main(reg, cli.WithName("mytool"), cli.WithCommands(commands))
}
```

The name is also the prefix of its environment variables (`MYTOOL_STORE`) and what recipes
record as their tool. Give op names a dot (`example.com/ops`), so they never meet a built-in
one. A build without a store's ops refuses the store, naming them. An op whose output is its
first input encoded implements `Encoding`, and browsing shows that input in its place.

An analyzer passes values back for later analysis with `emit.Remember(ns, values...)`, which
the store keeps and `emit.Recall(ns)` returns across every file. It is how a consumer that
knows how to carve a key out of one member feeds it to another analyzer: carve the key, call
`emit.Remember(aes.KeyNote, hex.EncodeToString(key))` (or `zipcrypto.PasswordNote`), and the
AES analyzer, holding no key of its own, opens the encrypted sibling. A remembered key counts
toward the analyzer's fingerprint, so adding one reopens what was left opaque before it was
known, in the same ingest or by a later `rescan`. A caller with a key in hand can
`store.AddNote(aes.KeyNote, []string{hex})` before ingesting, the same channel without a
secrets directory.

A format that can be decoded but not encoded again (lossy, or encrypted for a key that cannot
re-encrypt it) stays stored whole, but an analyzer can still give what it decodes as a view:
`emit.View(r, hint, op, params)`. The view is ingested and analyzed like a child, found by
`lookup`, listed by `views OBJECT`, laid out by `tree` beside its object as `object#view`, and kept while its object is, but no recipe builds the
object from it. With a registered decode op (a `Decoder`), r is nil: the archive decodes the
object itself, in one pass, and gives the view the recipe `op(object)`, plus any index the
decode wrote (`inflate@1`'s lets a range read start near it); its bytes are not kept, so a
read decodes it again. With none, r is the view and its bytes are stored. Should `compact`
later decompose the object into a recipe that reads the view, the view's bytes are kept then:
each would otherwise need the other. An analyzer that decomposes its object and also has views of it implements `Viewer`,
called once its recipe is stored: a streamed container's views come after its one pass. A newer
version of an analyzer that runs on an object again (`rescan`) replaces the views the older gave it.

## Compatibility

Releases are v0.x: from v0.1.0 the data (op versions, the store layout, the recipes'
encoding) is held to the rules below, so a store written by one release builds under every
later one; the Go API may change in any v0.x release. v1.0.0 will follow once the API has
held still.

A recipe written today must build forever, so a released op version never changes. `go
test` holds them to it:

- `testdata/ops/<op>/<version>/<case>/` fixtures are built and checked against the
  digests they record.
- `ops.lock` pins every fixture file's SHA-256 (fixtures name objects by BLAKE3): fixtures
  can be added, never changed or removed, and every registered op version must have some.
- `testdata/stores/` holds stores written by earlier versions, of each hash; every ref in
  them must still rebuild and verify against its aliases, which also pins the store layout
  and the recipes' canonical encoding.

`optest.Golden` and `optest.Lock` hold a consumer's ops to the same rules. To add a case or
an op version: write it in `builtin/compat_test.go`, then
`go test ./builtin -gen-fixtures -update-lock`. For a new historical store at a release:
`go test ./builtin -run TestHistoricalStores -gen-store <name>`.

## Block maps

The ext4 analyzer reads each file's block runs from the filesystem, so ingest needs no
delta: blocks no file claims are mapped from a metadata object, and zero blocks are left
out. Two ext4 images of consecutive portable-ruby releases (96 MB each, 37 MB of files)
stored as 14.3 MB, the second adding 0.4 MB.

For other filesystems, `blockmap.Map` hashes every 4 KiB block of an image and of its files, and records where
each file's blocks sit as runs. It parses nothing, so it works for any filesystem that
stores file data block-aligned. `blockmap@1` builds the image back: zeros, then each run
copied from its file. What no file holds (superblocks, inodes, directories) comes out as
zeros, and an `hdiffpatch@1` delta from that to the original supplies it.

```
reassemble debug blockmap map image.img files/ image.map.json
reassemble debug blockmap build image.map.json files/ rebuilt.img
zstd -19 --long=31 --patch-from=rebuilt.img image.img -o image.delta.zst
```

On two 1 GiB ext4 images from two releases of a device update (22,000 files, 680 MB of data each),
the rebuild matched the original SHA-256 on both. Each cost about 130 KB of map (zstd)
plus 0.7–0.9 MB of delta, a tenth of a percent of the image.
