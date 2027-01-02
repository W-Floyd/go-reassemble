# Lending a browser's cores to the server

Can the browsers looking at a mount's admin page do some of the server's work? **Yes: pack's deltas run in
them with no change to pack, which finishes sooner with a lender and no later with one that never answers.
Deltas are not low in bandwidth.** What is, password search above all, is not hooked up.

## What is worth lending

Seconds of one core for each MB sent (2027-01-01, M4 Max, one run each, other work on the machine):

| work | native | in wasm | the server's check of an answer |
|---|---|---|---|
| zip password search, 10 digits | 1,230 s in all, for some bytes sent | 1.8x as long | none to speak of |
| `.xz` encoder search, 5.0 MB of 30 | 1.36 s/MB | 2.4x | half the work: it compresses all of it again |
| deltas, a major release apart | 0.18 s/MB, zstd -1 | 1.3x | 0.1 s for 554 MB: it patches |
| deltas, a minor release apart | 0.06 s/MB | 1.3x | the same |
| deltas, a source tar | 0.014 s/MB | 1.2x | the same |

- A core diffing takes 4-13 MB/s compressed for binaries, so gigabit feeds some 8-25 of them, and Wi-Fi a few.
- `.xz`: an answer saves half at most, but that no encoder makes a file needs no check: a lender that is
  wrong there only costs the saving.
- Passwords: a lender that misses one leaves the member as it is now. The search is off by default (`--search`).

## How it works

`Farm` is a `reassemble.Differ` around hdiffpatch's, set on the registry. `mount` serves its routes if the
differ has any (`Web`), and both its pages, admin and read-only, then show **Lend to the server** at the top of every tab.

- `hdiff.wasm` (645 KB) is the vendored HDiffPatch, libsais and zstd, by `zig`, on one thread. All 48 chunks
  tried made the same bytes as native. A C++ throw traps: the worker loads the module again, and the server diffs it.
- A page has one stream of offers, however many cores, as a browser opens six connections to a host over HTTP/1.1.
  The stream is also how the server knows it is there: when it ends, its jobs are done at the server at once.
- Jobs are zstd, undone in the module: browsers do not offer to undo it over plain http.
- **The server's cores come first**, and lenders get what is over. While a core here has nothing to do, and no diff
  waits, it makes the job lent last that is not being made here yet; the first right patch wins. A lender that lost
  is told, and stops. A diff cannot be stopped in the server: one that lost goes on, but holds no slot, so new work starts
  beside it. A job late by the pace diffs have here is made here before any new work.
- Jobs are compressed only once asked for, so a lender that asks for none costs a copy.
- Every patch is applied and compared before pack sees it, by a patcher in Go (`../hdiff`), with bounds on its memory
  and refusing false sizes and trailing bytes. Pack then rebuilds the whole object before it stores the delta, as it does any.
- A right patch may still be large. A lender's first and one in 16 after are made here too, once a core is idle, as is
  any that raced. Over 10% larger, and the lender is thrown out; the patch is kept, and costs some space.
- A lender is thrown out for a wrong patch, large ones, or three late in a row, and its address refused for 10 minutes. An
  address has 64 slots at most. Jobs' ids are random, so only their lender can answer them.

`farm_test.go` has lenders that lie, fail, stall, leave and come back.

## Packing with it

The admin handler, its button and its worker loop, in Firefox on the same machine (M4 Max, 16 cores), without the kernel's
mount; the server on 4 cores (`GOMAXPROCS`), the browser lending 6. Four images, 341 MB, two releases each: 44 diffs.

| server's diffs | lender | time | server CPU | made by the lender |
|---|---|---|---|---|
| 4 at once | none | 6.2, 6.4, 6.4 s | 24.0-24.7 s | |
| 4 at once | takes 12 jobs, never answers | 6.1, 6.4, 6.7 s | 24.1-25.0 s | 0 |
| 4 at once | Firefox | 5.9, 5.5 s | 24.9, 23.6 s | 12, 11 |
| 1 at once (`-j 1`) | none | 15.1 s | 25.1 s | |
| 1 at once | Firefox | 6.2 s | 20.6 s | 22 |

- The gain is small where the server has cores of its own, as few pairs here are ready at once: one's base waits for another.
- **Racing costs the saving of CPU.** Lending first, and waiting for it, took the server from 25-26 s to 12-13, and packed
  slower. `FARM_LOCAL` is what is left to choose: fewer cores here, more lent.
- A lender on another machine, over a network, is untried.
- The deltas came to 0.1% more, zstd on one thread and several differing.

Run in a Linux container too, mounted by FUSE: the mount and its routes came up, but the VM's disk failed during the pack.
On macOS, macFUSE never finished mounting.

## Before it is more than a spike

1. Measure it from another machine, on the trial server: that is where pack takes 26 minutes of deltas on many cores.
2. Lend by what the lender's link has carried. Zstd could go on a fast one.
3. Pack's `-j` must exceed the server's cores to have work to lend, and its memory budget (`--mem`) bounds both.
4. HDiffPatch's C++ still reads a patch once Go has passed it, in pack's own check and in every later build. What Go passes
   is well formed, but a patch written in Go from what was read would leave the C++ nothing of a stranger's.
5. Limits are by address: people behind one proxy or NAT share its slots, and one of them can get all refused.
   A lender is sent parts of whatever is packed, deleted files not yet collected included, which the read-only page does not list.
6. Password and `.xz` search need a way in: both are inside their analyzers, where deltas have `Differ`.
   Passwords are the better fit for slow links.

## Run

```
spike/wasm/farm/build.sh OUT
go build -o server ./spike/wasm/farm/server
FARM_DIR=OUT ./server --store STORE -j 30 mount --http 127.0.0.1:8080 DIR
```

`FARM_LOCAL` is how many diff at the server; without it, all cores. The first table:

```
go run ./spike/wasm/farm/survey chunks BASE TARGET JOBS && node spike/wasm/farm/survey/node.mjs OUT/hdiff.wasm JOBS
go run ./spike/wasm/farm/survey xz FILE.xz
go run ./spike/wasm/farm/survey zip
```
