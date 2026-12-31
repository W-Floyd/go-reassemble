// What /api/mount/chunks tells, and how it is laid out: nothing here is drawn, or a widget's.
import 'dart:math';

const waiting = 0, active = 2, done = 3;
const stateNames = ['waiting', 'read, to be unpacked', 'under way', 'done', 'stored already'];

class Strip {
  Strip(this.id);
  final int id;
  String op = '', name = '';
  int total = 0, state = 0, under = 0, at = 0, len = 0, front = 0;
  List<int> ends = [], states = [];
}

class Block {
  Block(this.strip, this.up, this.level, this.lo, this.hi);
  final Strip strip;
  final Block? up;
  final int level;
  final double lo, hi;
}

typedef Hit = ({Block block, int cell});

void apply(Map<int, Strip> strips, Map<String, dynamic> ev) {
  for (final id in ev['gone'] as List? ?? const []) {
    strips.remove(id);
  }
  for (final t in (ev['tasks'] as List? ?? const []).cast<Map<String, dynamic>>()) {
    final s = strips.putIfAbsent(t['id'] as int, () => Strip(t['id'] as int))
      ..op = t['op'] as String
      ..name = t['name'] as String
      ..total = t['total'] as int
      ..state = t['state'] as int
      ..under = t['under'] as int? ?? 0
      ..at = t['at'] as int? ?? 0
      ..len = t['len'] as int? ?? 0;
    if (t['reset'] as bool? ?? false) {
      s.ends = [];
      s.states = [];
    }
    final from = t['from'] as int;
    s.ends.length = from;
    var at = from > 0 ? s.ends[from - 1] : 0;
    for (final n in t['lens'] as List) {
      s.ends.add(at += n as int);
    }
    while (s.states.length < s.ends.length) {
      s.states.add(waiting);
    }
    for (final r in t['runs'] as List) {
      final [i as int, n as int, state as int] = r as List;
      s.states.fillRange(min(i, s.states.length), min(i + n, s.states.length), state);
    }
  }
  for (final f in ev['fronts'] as List? ?? const []) {
    final [id as int, front as int] = f as List;
    strips[id]?.front = front;
  }
}

/// The first cell that ends after byte [at].
int firstAfter(List<int> ends, num at) {
  var lo = 0, hi = ends.length;
  while (lo < hi) {
    final m = (lo + hi) >> 1;
    if (ends[m] > at) {
      hi = m;
    } else {
      lo = m + 1;
    }
  }
  return lo;
}

/// Lays out [row]'s strips: each under the place it is of in the one above, as wide as that.
List<Block> blocksOf(Map<int, Strip> strips, int row) {
  final under = <int, List<Strip>>{}, out = <Block>[];
  for (final s in strips.values) {
    if (s.under != 0) (under[s.under] ??= []).add(s);
  }
  void lay(Strip s, Block? up, int level, double lo, double hi) {
    final b = Block(s, up, level, lo, hi);
    double across(int v) => lo + (hi - lo) * min(1, v / max(1, s.total));
    out.add(b);
    for (final k in under[s.id] ?? const <Strip>[]) {
      lay(k, b, level + 1, k.len > 0 ? across(k.at) : lo, k.len > 0 ? across(k.at + k.len) : hi);
    }
  }

  final top = strips[row];
  if (top != null) lay(top, null, 0, 0, 1);
  return out;
}

/// The block at [level] and [x], how far across the job, or one beside it within [near].
Hit? hitAt(List<Block> blocks, int level, double x, double near) {
  double off(Block b) => max(max(b.lo - x, x - b.hi), 0);
  Block? block;
  for (final b in blocks) {
    if (b.level == level && off(b) <= near && (block == null || off(b) < off(block))) block = b;
  }
  if (block == null || block.strip.ends.isEmpty) return null;
  final i = firstAfter(block.strip.ends, (x - block.lo) / (block.hi - block.lo) * block.strip.total);
  return (block: block, cell: i.clamp(0, block.strip.ends.length - 1));
}
