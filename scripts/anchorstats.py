#!/usr/bin/env python3
"""Pack's pairs by the share of the target's anchors their base holds: how well anchors
predict a delta, and what dropping pairs below a share would save. What reassemble's
DefaultAnchorCut was chosen by; measure on a pack run with --tune anchor-cut=0, so every pair
is diffed and its outcome logged.

    python3 -I scripts/anchorstats.py PACK.log [MIN_ANCHORS]
"""
import re
import sys
from collections import defaultdict

delta = re.compile(r": delta of (\d+) bytes against \S+ \([^)]*anchors (\d+)/(\d+); alone (\d+)\) in ([\d.]+)s \(diff ([\d.]+)s, anchors ([\d.]+)s")
nodelta = re.compile(r": no delta: (\d+) bytes against \S+ \([^)]*anchors (\d+)/(\d+)\), alone (\d+) in ([\d.]+)s \(diff ([\d.]+)s, anchors ([\d.]+)s")
probed = re.compile(r": no delta: probe against \S+ \([^)]*anchors (\d+)/(\d+)\) kept ([\d.]+) of its slices alone in ([\d.]+)s \(diff ([\d.]+)s, anchors ([\d.]+)s")

# A target with fewer anchors than this is always diffed: its share says little, and its
# diff costs little.
MIN_ANCHORS = int(sys.argv[2]) if len(sys.argv) > 2 else 16
small = []
cut = re.compile(r": no delta: base \S+ \([^)]*anchors (\d+)/(\d+)\) holds under")
dropped = 0
pairs = []  # (share, outcome, delta/alone or None, seconds, diff seconds, anchor seconds)
for line in open(sys.argv[1], errors="replace"):
    if m := delta.search(line):
        d, s, n, alone, t, dt, at = m.groups()
        (pairs if int(n) >= MIN_ANCHORS else small).append((int(s) / max(int(n), 1), "delta", int(d) / max(int(alone), 1), float(t), float(dt), float(at)))
    elif m := nodelta.search(line):
        d, s, n, alone, t, dt, at = m.groups()
        (pairs if int(n) >= MIN_ANCHORS else small).append((int(s) / max(int(n), 1), "no delta", int(d) / max(int(alone), 1), float(t), float(dt), float(at)))
    elif cut.search(line):
        dropped += 1
    elif m := probed.search(line):
        s, n, _, t, dt, at = m.groups()
        (pairs if int(n) >= MIN_ANCHORS else small).append((int(s) / max(int(n), 1), "probed out", None, float(t), float(dt), float(at)))

if not pairs:
    sys.exit("no pairs with anchors in " + sys.argv[1])

edges = [0, 0.01, 0.05, 0.1, 0.2, 0.3, 0.5, 0.7, 0.9, 1.01]
rows = defaultdict(list)
for p in pairs:
    for lo, hi in zip(edges, edges[1:]):
        if lo <= p[0] < hi:
            rows[(lo, hi)].append(p)
            break

if dropped:
    print(f"{dropped} pairs dropped by the anchor cut, outcome unknown: run pack with --tune anchor-cut=0 to measure")
print(f"{len(small)} pairs with under {MIN_ANCHORS} target anchors left out ({sum(p[3] for p in small):.1f}s, {sum(p[1] == 'delta' for p in small)} deltas)")
print(f"{len(pairs)} pairs; anchoring took {sum(p[5] for p in pairs):.1f}s in all, diffs {sum(p[4] for p in pairs):.1f}s, pairs {sum(p[3] for p in pairs):.1f}s\n")
print(f"{'anchors shared':>15} {'pairs':>6} {'delta':>6} {'no delta':>9} {'probed out':>11} {'median delta/alone':>19} {'pair time':>10}")
for (lo, hi), ps in sorted(rows.items()):
    kept = sorted(p[2] for p in ps if p[1] == "delta")
    med = f"{kept[len(kept) // 2]:.3f}" if kept else "-"
    print(f"{lo:>6.2f} - {min(hi, 1):<6.2f} {len(ps):>6} {sum(p[1] == 'delta' for p in ps):>6} {sum(p[1] == 'no delta' for p in ps):>9} "
          f"{sum(p[1] == 'probed out' for p in ps):>11} {med:>19} {sum(p[3] for p in ps):>9.1f}s")

print("\nRejecting pairs below a share, before diffing:")
for cut in edges[1:-1]:
    below = [p for p in pairs if p[0] < cut]
    lost = [p for p in below if p[1] == "delta"]
    print(f"  below {cut:.2f}: {len(below)} pairs, {sum(p[3] for p in below):.1f}s saved, {len(lost)} deltas lost")
