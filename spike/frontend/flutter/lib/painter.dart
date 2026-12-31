import 'dart:math';
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:flutter/widgets.dart';

import 'strips.dart';

const stripHigh = 18.0, levelHigh = 24.0;

typedef MapColors = ({Color card, Color text, List<Color> states});

class MapPainter extends CustomPainter {
  MapPainter({required this.blocks, required this.view, required this.hit, required this.colors, required this.dpr, required Listenable repaint}) : super(repaint: repaint);
  final List<Block> Function() blocks;
  final (double, double) Function() view;
  final Hit? Function() hit;
  final MapColors colors;
  final double dpr;

  @override
  void paint(Canvas canvas, Size size) {
    canvas.clipRect(Offset.zero & size);
    final (a, b) = view();
    final rects = _Rects(), over = hit();
    double px(double x) => (x - a) / (b - a) * size.width * dpr;
    final W = (size.width * dpr).round(), past = <int, int>{}, names = <(Block, double, double, double)>[];
    for (final k in blocks()) {
      final lo = px(k.lo), hi = px(k.hi);
      if (hi <= 0 || lo >= W) continue;
      final x0 = max(0, lo.floor()), x1 = max(x0 + 1, min(W, hi.round())), y = k.level * levelHigh;
      if (x1 - x0 == 1 && past[k.level] == x0) continue; // one of many in a pixel
      past[k.level] = x1 - 1;
      if (k.level > 0) rects.add(x0 / dpr, y - (levelHigh - stripHigh), x1 / dpr, y, colors.states[k.strip.state].withValues(alpha: .35));
      final each = max(1, k.strip.total) / (hi - lo);
      _cells(rects, k.strip, x0, x1, y, max(0, (x0 - lo) * each), each);
      if (x1 - x0 > 48 * dpr) names.add((k, x0 / dpr, x1 / dpr, y));
    }
    rects.draw(canvas);
    for (final (k, x0, x1, y) in names) {
      final t = TextPainter(
        text: TextSpan(
          text: '${k.strip.op} ${k.strip.name}',
          style: TextStyle(fontSize: 11, color: colors.text),
        ),
        maxLines: 1,
        ellipsis: '…',
        textDirection: TextDirection.ltr,
      )..layout(maxWidth: x1 - x0 - 12);
      canvas.drawRect(Rect.fromLTWH(x0 + 2, y + 2, t.width + 6, 14), Paint()..color = colors.card.withValues(alpha: .8));
      t.paint(canvas, Offset(x0 + 5, y + (stripHigh - t.height) / 2));
      t.dispose();
    }
    if (over != null) {
      final b = over.block, x0 = max(0.0, px(b.lo) / dpr), x1 = min(size.width, px(b.hi) / dpr);
      canvas.drawRect(
        Rect.fromLTRB(x0 + .5, b.level * levelHigh + .5, max(x0 + 1, x1 - .5), b.level * levelHigh + stripHigh - .5),
        Paint()
          ..style = PaintingStyle.stroke
          ..color = colors.text,
      );
    }
  }

  /// Gives each column of pixels a band for each state, as high as its share of the bytes there.
  void _cells(_Rects rects, Strip s, int x0, int x1, double top, double first, double each) {
    rects.add(x0 / dpr, top, x1 / dpr, top + stripHigh, colors.states[waiting]);
    final ends = s.ends, states = s.states, n = ends.length, share = Float64List(5), high = stripHigh * dpr;
    var i = firstAfter(ends, first);
    for (var x = x0; x < x1; x++) {
      final from = first + (x - x0) * each, to = from + each;
      share.fillRange(0, 5, 0);
      while (i < n && ends[i] <= from) {
        i++;
      }
      for (var j = i; j < n; j++) {
        final start = j > 0 ? ends[j - 1] : 0;
        if (start >= to) break;
        final left = max(from, start.toDouble()), here = min(to, ends[j].toDouble()) - left, state = states[j];
        final past = state == active ? (s.front - left).clamp(0.0, here) : 0.0;
        share[state] += here - past;
        share[done] += past;
        i = j;
      }
      var y = high;
      for (var k = 4; k > waiting; k--) {
        if (share[k] <= 0) continue;
        final h = min(y, max(1.0, (high * share[k] / each).roundToDouble()));
        rects.add(x / dpr, top + (y - h) / dpr, (x + 1) / dpr, top + y / dpr, colors.states[k]);
        y -= h;
      }
    }
  }

  @override
  bool shouldRepaint(MapPainter old) => old.colors != colors || old.dpr != dpr;
}

/// Rectangles drawn in a few calls: tens of thousands of drawRect are far slower.
class _Rects {
  var _at = Float32List(1 << 16), _colors = Int32List(1 << 15);
  var _n = 0; // vertices
  static const _most = 2400; // of a call: skwasm runs out of memory bounds on tens of thousands

  void add(double x0, double y0, double x1, double y1, Color color) {
    if (_n + 6 > _colors.length) {
      _at = Float32List(_at.length * 2)..setAll(0, _at);
      _colors = Int32List(_colors.length * 2)..setAll(0, _colors);
    }
    _at.setAll(_n * 2, [x0, y0, x1, y0, x0, y1, x1, y0, x1, y1, x0, y1]);
    _colors.fillRange(_n, _n + 6, color.toARGB32());
    _n += 6;
  }

  void draw(Canvas canvas) {
    for (var i = 0; i < _n; i += _most) {
      final end = min(_n, i + _most);
      final v = ui.Vertices.raw(ui.VertexMode.triangles, Float32List.sublistView(_at, i * 2, end * 2), colors: Int32List.sublistView(_colors, i, end));
      canvas.drawVertices(v, BlendMode.dst, Paint());
      v.dispose();
    }
  }
}
