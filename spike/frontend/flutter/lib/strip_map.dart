import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'dart:math';

import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:web/web.dart' as web;

import 'api.dart';
import 'painter.dart';
import 'strips.dart';
import 'theme.dart';

class StripMap extends StatefulWidget {
  const StripMap({super.key, required this.row});
  final int row;
  @override
  State<StripMap> createState() => _StripMapState();
}

class _StripMapState extends State<StripMap> {
  final _strips = <int, Strip>{}, _changed = ValueNotifier(0), _tip = OverlayPortalController();
  late final web.EventSource _source;
  var _blocks = <Block>[], _view = (0.0, 1.0), _levels = 3, _width = 1.0;
  Offset _pointer = Offset.zero, _global = Offset.zero;
  Hit? _hit;
  Timer? _resting;
  ({double x, double a, double b, bool moved})? _drag;

  bool get _zoomed => _view.$2 - _view.$1 < 1;

  @override
  void initState() {
    super.initState();
    HardwareKeyboard.instance.addHandler(_key);
    _source = web.EventSource('/api/mount/chunks')
      ..onopen = ((web.Event _) => _strips.clear()).toJS // each connection is sent them all
      ..onmessage = ((web.MessageEvent e) {
        apply(_strips, jsonDecode((e.data as JSString).toDart) as Map<String, dynamic>);
        _blocks = blocksOf(_strips, widget.row);
        final levels = _blocks.fold(_levels, (n, b) => max(n, b.level + 1));
        if (levels != _levels) setState(() => _levels = levels);
        _changed.value++;
        if (_blocks.isNotEmpty) WidgetsBinding.instance.addPostFrameCallback((_) => web.window.performance.mark('map'));
      }).toJS;
  }

  @override
  void dispose() {
    _source.close();
    _resting?.cancel();
    _changed.dispose();
    HardwareKeyboard.instance.removeHandler(_key);
    super.dispose();
  }

  bool _key(KeyEvent e) {
    if (e is! KeyDownEvent || e.logicalKey != LogicalKeyboardKey.escape || !_zoomed) return false;
    _look(0, 1);
    return true;
  }

  double _at(Offset p) => _view.$1 + (_view.$2 - _view.$1) * p.dx / _width;

  void _look(double a, double b) {
    final w = min(1.0, max(b - a, 1e-8)), was = _zoomed;
    a = max(0.0, min(a, 1 - w));
    _view = (a, a + w);
    _changed.value++;
    if (was != _zoomed) setState(() {});
  }

  void _hideTip() {
    _resting?.cancel();
    if (_tip.isShowing) _tip.hide();
  }

  Hit? _under() {
    final level = _pointer.dy ~/ levelHigh;
    return _pointer.dy - level * levelHigh > stripHigh ? null : hitAt(_blocks, level, _at(_pointer), 3 * (_view.$2 - _view.$1) / _width);
  }

  void _hover(PointerHoverEvent e) {
    _pointer = e.localPosition;
    _global = e.position;
    final old = _hit, now = _hit = _under();
    if (now?.block.strip != old?.block.strip || now?.cell != old?.cell || !_tip.isShowing) {
      _hideTip();
      if (now != null) _resting = Timer(const Duration(milliseconds: 600), _tip.show);
    }
    _changed.value++;
  }

  void _signal(PointerSignalEvent e) {
    if (e is! PointerScrollEvent) return;
    GestureBinding.instance.pointerSignalResolver.register(e, (_) { // or the page scrolls, too
      _hideTip();
      final (a, b) = _view;
      final x = _at(e.localPosition), k = exp(e.scrollDelta.dy.clamp(-50, 50) / 100);
      _look(x - (x - a) * k, x + (b - x) * k);
    });
  }

  void _down(PointerDownEvent e) {
    _hideTip();
    _drag = (x: e.localPosition.dx, a: _view.$1, b: _view.$2, moved: false);
  }

  void _move(PointerMoveEvent e) {
    final d = _drag!, by = d.x - e.localPosition.dx;
    if (!d.moved && by.abs() <= 4) return;
    _drag = (x: d.x, a: d.a, b: d.b, moved: true);
    _look(d.a + by / _width * (d.b - d.a), d.b + by / _width * (d.b - d.a));
  }

  void _up(PointerUpEvent e) {
    if (_drag?.moved ?? true) return;
    var b = _hit?.block;
    if (b == null) return;
    while (b != null && (b.lo, b.hi) == _view) {
      b = b.up;
    }
    _look(b?.lo ?? 0, b?.hi ?? 1);
  }

  Widget _tipOf(BuildContext context) => ValueListenableBuilder(
    valueListenable: _changed,
    builder: (context, _, _) {
      final hit = _hit, p = Palette.of(context);
      if (hit == null) return const SizedBox.shrink();
      final s = hit.block.strip, up = hit.block.up, cell = min(hit.cell, s.ends.length - 1), from = cell > 0 ? s.ends[cell - 1] : 0;
      final rows = [
        ('Size', bytes(s.total)),
        ('State', stateNames[s.state]),
        ('Chunk', '${grouped(cell + 1)} of ${grouped(s.ends.length)}, ${stateNames[s.states[cell]]}'),
        ('Where', '${bytes(s.ends[cell] - from)} at ${bytes(from)}'),
        if (up != null) ('Part of', '${up.strip.op} ${up.strip.name}'),
      ];
      return IgnorePointer(
        child: CustomSingleChildLayout(
          delegate: _Beside(_global),
          child: Container(
            constraints: const BoxConstraints(maxWidth: 480),
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
            decoration: BoxDecoration(color: p.card, border: Border.all(color: p.dim), borderRadius: BorderRadius.circular(8), boxShadow: const [BoxShadow(color: Color(0x44000000), blurRadius: 16, offset: Offset(0, 4))]),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('${s.op} ${s.name}', style: const TextStyle(fontWeight: FontWeight.bold)),
                const SizedBox(height: 4),
                Table(
                  defaultColumnWidth: const IntrinsicColumnWidth(),
                  children: [
                    for (final (k, v) in rows) TableRow(children: [Padding(padding: const EdgeInsets.only(right: 12), child: Text(k, style: TextStyle(color: p.dim))), Text(v)]),
                  ],
                ),
              ],
            ),
          ),
        ),
      );
    },
  );

  @override
  Widget build(BuildContext context) {
    final p = Palette.of(context), high = _levels * levelHigh - 6;
    return Padding(
      padding: const EdgeInsets.fromLTRB(14, 0, 14, 10),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          OverlayPortal(
            controller: _tip,
            overlayChildBuilder: _tipOf,
            child: LayoutBuilder(
              builder: (context, box) {
                _width = box.maxWidth;
                return Listener(
                  onPointerSignal: _signal,
                  onPointerDown: _down,
                  onPointerMove: _move,
                  onPointerUp: _up,
                  child: MouseRegion(
                    cursor: SystemMouseCursors.click,
                    onHover: _hover,
                    onExit: (_) {
                      _hit = null;
                      _hideTip();
                      _changed.value++;
                    },
                    child: Container(
                      foregroundDecoration: _zoomed ? BoxDecoration(border: Border.all(color: p.active, width: 2)) : null,
                      child: RepaintBoundary(
                        child: CustomPaint(
                          size: Size(box.maxWidth, high),
                          painter: MapPainter(
                            blocks: () => _blocks,
                            view: () => _view,
                            hit: () => _hit,
                            colors: p.map,
                            dpr: MediaQuery.devicePixelRatioOf(context),
                            repaint: _changed,
                          ),
                        ),
                      ),
                    ),
                  ),
                );
              },
            ),
          ),
          if (_zoomed) Padding(padding: const EdgeInsets.only(top: 10), child: OutlinedButton(onPressed: () => _look(0, 1), child: const Text('Zoomed in: see all'))),
        ],
      ),
    );
  }
}

/// Puts the tip by the pointer, all of it in the window.
class _Beside extends SingleChildLayoutDelegate {
  _Beside(this.at);
  final Offset at;
  @override
  BoxConstraints getConstraintsForChild(BoxConstraints box) => box.loosen();
  @override
  Offset getPositionForChild(Size size, Size child) =>
      Offset(max(8, min(at.dx + 14, size.width - child.width - 8)), at.dy + 22 + child.height <= size.height ? at.dy + 14 : at.dy - 14 - child.height);
  @override
  bool shouldRelayout(_Beside old) => old.at != at;
}
