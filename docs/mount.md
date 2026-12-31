# A folder that decomposes what is dropped in it

`reassemble mount DIR` serves the refs as files that can be written, renamed and deleted. A file
dropped in is readable at once, and is decomposed in the background.

```
reassemble --store STORE mount [--prefix REFS] [--settle 5s] [--ingests 4] [--ignore PATTERNS] [--pack 1m] [--rescan=false] [--http 127.0.0.1:8080] [--http-readonly ADDR] DIR
getfattr -n user.reassemble.id FILE              # its hash once stored; none while waiting
```

It runs in the foreground, for systemd or the like to keep. Linux needs `/dev/fuse`, and
`fusermount3` unless root. macOS needs macFUSE: the code compiles there, but has not been run.

## How

- A file written is a plain file under `STORE/mount/files`, by its ref's name. Once nobody has had
  it open for writing for `--settle`, it is ingested, checked to rebuild from the store
  (`--verify=false` skips that), named by its ref, and the copy deleted.
- Files are finished one after another, not all at the end: another is begun beside those being worked on
  only once they have left a quarter of the cores idle for 10 s, and no more than `--ingests` at once,
  those being checked among them. Cores idle while an ingest checks that what is stored already can be rebuilt,
  which can take a minute after a restart, do not count: only one can at a time, and the others wait for it. Checking one takes cores as storing another does.
- That check builds nothing already proven, and every recipe was as it was stored: it looks in the index
  that all the file is made of is there, files' sizes included, and builds only what is still provisional.
  Bytes that changed on disk since are not found: `verify` rebuilds it all.
- The copy wins over the ref, so there is no other state: a daemon that died finds what is left to
  do by listing the directory. A ref keeps the previous version until the new one is stored.
- Opened for writing meanwhile, the ingest is cancelled and starts over later. Writing to a
  stored file first copies it back out, whole.
- Commits are not synced (`synchronous=NORMAL`), so the write-ahead log is synced before a copy is
  deleted: it is the only other one.
- A file whose name matches a pattern of `--ignore` is left alone: kept and readable under `STORE/mount/files`, never
  ingested, and writing it stops no rescan or pack and puts none off. The patterns are of the name without its directory,
  with `*`, `?` and `[a-z]`, commas between them; by default what downloads under way are called: `*.aria2`, `*.aria2__temp`,
  `*.part`, `*.crdownload`. `--ignore ''` ignores none. Renamed to a name that matches none, it is stored as any
  other is; the admin page's **Store now** stores it as it is.
- Deleting a file deletes its ref; gc and the retention apply as ever.
- Once files were stored and nothing has happened for `--pack`, the whole store is packed, not only
  the refs mounted. An ingest stops it, keeping the deltas made, and it goes on from them later;
  `STORE/mount/unpacked` says it is owed, across restarts. `--pack 0` turns it off.
- Once files were stored and nothing has happened for `--settle`, files stored cut into parts, on their
  own or in an archive, are joined, as a rescan joins them (`Archive.JoinParts`). An ingest stops it,
  and it starts again after. It goes before a pack. Parts not all there are left for when more is stored.
- If the analyzers, their versions or secrets are not those the last whole rescan began with, the
  store is rescanned from the start of the mount (`--rescan=false`: not), so an upgrade reaches what
  is stored. The store notes which those were when a rescan finishes, so one cut short is done by
  the next mount, and a store never rescanned gets one. An ingest stops it, and it starts again once
  nothing has happened for `--settle`, passing over what it finished. It goes before a pack, and is
  owed one for what it decomposes. An op replaced without raising its analyzer's version is not
  noticed (`rescan --redo`), and old recipes stay beside the new.
- Times and modes are notes in the store (`mount`), without which rsync copies everything again.
  Empty directories are kept in `STORE/mount/files`.

A library mounts a store with `mount.Serve`.

## The web pages

Two, each served only if given an address, and each a server of its own, so one can be let out and
the other not:

- `--http`, admin. **Status**: the store's totals, files waiting, what is being worked on, space, the
  log; pause, pack now, rescan, gc, sweep, purge, store a file now. **Deleted**: the last 200 versions deleted or replaced,
  each put back by a click, from trash if gc took it. **Browse**: `serve`'s page, with the files
  not stored yet too, to be downloaded as they are. One being stored lists what is found in it so far,
  and says the list is not complete; what is stored of that opens as anything else does.
  What a container holds is listed a folder at a time, or with **folders** off as every path.
  **Map** draws a folder, a ref or a container as nested boxes as large as the files are themselves,
  coloured by how each is stored, its type, or how many places hold it. What a container holds is drawn
  as shares of the container's own size. Click to go in. What is held in several places counts in each.
  Only containers that are 1/1000 of the whole or more are looked in, the largest 1000 at most: go in
  for what is in the rest.
- `--http-readonly`: the totals, and **Browse**. It has no route that changes anything, and of the mount
  says only how many files wait. Recipes' params are left out of build plans, as those of
  decrypted files hold the key or password; what they decrypted can be read like the rest.

**Working on** is one stack (`Archive.Status`, `Archive.Chunks`). The walk that counts the store's objects
is not in it, but beside the totals. Its top strip is all in hand, each job as
wide as its size, 8% at least: a file from its start until it is verified, a pack, a rescan. Under each part
of a job is what that is made of, at its place in it, and so on down, as deep as it goes: a file stored in
an image, a delta in the blob a pack is at. The stack gets deeper as levels are reached, and no shallower
until all has ended. Below it each job has one line: how much is done, what an object read to its end still
waits for, and the time left, or that it waits for cores the files being stored leave idle. The 8 longest at it are shown, the rest summed up. One ended stays, greyed,
saying how far it had got, until another takes its place, and goes a minute after if none does. A pass over
one object is one job with it.

Each strip shows its chunks: waiting, read and to be unpacked, under way, done, or stored already. A container whose list of
files comes at its end, as a zip's does, is read through before any file new in it is unpacked. They are the objects of a pass, a
delta's windows, the files of a container read as a stream and what is between them, a joined file's parts
as they are hashed, and a build's segments, of objects of 8 MB or more (deltas of any size), however little of the job each is: zoom in on what is too narrow to tell apart. What is done
stays until its job ends (under a pass's objects long done, once there are thousands of blocks, only what is
wide enough to show in the pass), and a build (a verify's, say) shows all it is to do from the start, as its recipes
say, and as stored already what it then need not build, another having just built it, and in a row each what it builds of inputs that go to no one place in it, a whole image read to make a part's hash tree, say; looking for split files shows each name it is to look at, and under it the last part read and what is built for that, with no time
left, as one name may take as long as all the others; looking for split images shows each part it is to read, of
the containers not looked at before, and is not done where there are none; an ingest shows where a zip's files are from the start, by its directory, but not what is in one until
it is opened; under a file found stored already, the check that it can still be rebuilt, once that takes over a second, with how many recipes it has read. An image of logical partitions shows them all from the start. Other containers read at random, not as a stream, show only the files under way: where the others
are is known only once they are done. A file joined from a container's members, as a split image is, is at
no one place in it: its joining is a strip below all of them, as wide as the container, and its unpacking
another below that. A file being verified shows the recipes in it still to be proven, each check at its place in the
file, and how many are done; the rest is as stored already. Before a file is joined, the check of whether the container's parts of an image go together has a strip, a chunk for
each part, and what is built to read it. What a strip has shown as done stays so, and stays there: what is done next at the same place, as a file checked,
then read, has a strip below it.

Click a block, or a job's line, to fill the width with it and all beneath it, and again to go back up; scroll
to zoom, drag to move, Esc or the button under it, there while zoomed in, to see all. Drag the grip under it to make the view higher or lower, kept in
the browser: the strips fill it, and where they would be too low for a name, drag it to see the rest.
A double-click puts it back. The pointer names a block and all it is in, with how far it is, and
picks a chunk too narrow to see when it is beside it. Every chunk is kept up to 65,536 to a task; past that
neighbours are merged in twos, and the page says how many a cell is. Where several share a pixel its column is
split by their share of the bytes, and any state there has at least a pixel. Under a delta's strip is its
base, each chunk tied to the window of it that it is diffed against: where most of the anchors they share say
it sits, or, faint, a guess when they share none. Pink is how much of a chunk its delta had to hold. Changes
come as server-sent events (`/api/mount/chunks`, admin only) at most every 100 ms, while the page is seen.

A pack's blocks are the blobs it goes through, left to right in about the order it should get to them, by
what each is expected to cost. Each shows what became of it: a delta, pink by how much of the blob it still
takes; kept whole, as nothing like it was found, or as no delta was worth it; or tried by an earlier pack
against the same files. The pointer names the file, what holds it, and for a delta its base and what it
saved (`/api/mount/packed`), looked up once it rests there. The pack's line sums up the savings so far. Like
the rest this is of the pack under way: once it ends, only its line stays.

**Rescan** is the `rescan` command: it offers what is stored to analyzers that have not tried it, or whose
version or secrets changed, those being the ones the mount started with. It is the rescan a mount
starts with, for when that was turned off, or for objects since imported or stored with less effort.
`--redo` is the command's only.

Both show the whole store whatever `--prefix`, and ask for no password. Pages of other sites cannot use
them: requests of another origin are refused, and so is any host name but this machine's or the
address's own, which a site could have pointed here (a proxy in front must send one of those). Stored
files are served sandboxed, so an HTML file in an archive runs no script. Browse loads Tailwind,
Alpine and d3-hierarchy from a CDN, as `serve` does, and those run with the page's rights.

The number of objects and how they are made take a walk of every recipe (6 s for a million objects), so
they are kept for 20 times as long as it took, 10 s at least, however many ask. The files, their size and
the disk they take are read in moments, and so are as they are now.

**Collect garbage**, **Sweep** and **Purge** are the `gc`, `sweep` and `purge` commands, and ask
first. An ingest stops any, and it starts again once nothing has happened for `--settle`; a pack or rescan
gives way to them, and goes on after. What gc moves to trash can be restored until purged; what sweep and purge destroy
cannot. Purge takes only what has been in trash for longer than the store's retention (`trash --retention`, 30
days unless set), or for as long as is asked for this once (`purge --older-than`), 0 being all of it. Stopped, it keeps what it has done. It rebuilds nothing first:
that is `purge --rebuild`.
A file deleted or replaced is collected only after the retention too, unless less is asked for (`gc --older-than`): a gc and then a
purge, both of 0 days, free its space at once, but for what was stored or read in the last minutes.

## Tested

Linux arm64 in Docker, 2026-12-29:

- 400 random operations a run against the mount and a plain directory alike, files being stored
  meanwhile and the mount restarted: 72 seeds agree. The test fails if the check for a
  write during an ingest is taken out. It found one bug, a chmod lost as its file was stored.
- 30 `kill -9`s during writes, 20 restarts finding files waiting: nothing lost, every ref verifies.
- Packing runs in two thirds of those runs. Stopped by a file dropped in, and by Ctrl-C, it went on
  to the same end.
- The pages: each refusal above, pause, store, pack, and both versions of a file brought back, one
  from trash; that the read-only one refuses every action, and never gives the key of a
  decrypted file, which admin's plan does. Both by hand in Firefox.
- rsync (the second run transfers nothing), git init/commit/clone, `sed -i`.

Not tested: a power loss, a full disk, an ingest that fails (it is tried again, up to 10 minutes
apart, the copy kept), files of many GB, macOS.

## Speed

16 cores, one run each, page cache warm:

| | mount | without |
|---|---|---|
| write 1 GiB | 0.67 s | 0.30 s, `cp` to the disk |
| store 33 MB tar.gz (142 MB tar), checked | 4.9 s | 4.3 s, `ingest`, unchecked |
| store 1 GiB of noise, checked | 1.2 s | 1.0 s, `ingest`, unchecked |
| read that tar.gz, rebuilt | 1.1 s | 0.57 s, `get` |
| read that 1 GiB | 0.87 s | 0.41 s, `get` |
| 2,239 small files | written in 0.6 s, stored 2.9 s later, 1 s of it `--settle` | |

While three large files were ingested, renaming a stored file took 2 ms (64 at worst) and reading
a small one 1 ms (113 at worst).

Two releases of a source tree, a 37 MB tar.gz each, a line added to a quarter of the files:
250 deltas in 1.5 s, 87 MB of blobs (before compression) as 76 KB. A small file dropped in meanwhile
was stored as fast as ever.

## Limits

- **Trash.** What pack replaces takes its space until `purge`, 30 days on, which is run only
  when asked for: packing first costs a little space, then saves it.
- **Space.** A file takes its full size in the store's filesystem until ingested, and a full disk
  fails the write.
- **One byte changed in a large stored file** copies it out and ingests it all again. Fine for
  dropping releases in; wrong for a database or a disk image in use.
- A reader with a stored file open does not see a later writer's changes until it opens it again.
- No symlinks, hard links, extended attributes or changes of owner. Names with control characters
  are refused.
- Files dropped less than `--pack` apart without end keep it from packing.
- After a `kill -9` the mountpoint must be freed by `umount -l` before the next mount.

What is left to do is in TODO.md, "Mount".
