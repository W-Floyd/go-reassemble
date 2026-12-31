import 'package:flutter/material.dart';

import 'painter.dart';

class Palette extends ThemeExtension<Palette> {
  const Palette({required this.bg, required this.card, required this.line, required this.dim, required this.link, required this.active, required this.map});
  final Color bg, card, line, dim, link, active;
  final MapColors map;

  static const light = Palette(
    bg: Color(0xfff8fafc), card: Color(0xffffffff), line: Color(0xffe2e8f0), dim: Color(0xff64748b), link: Color(0xff1d4ed8), active: Color(0xffd97706),
    map: (card: Color(0xffffffff), text: Color(0xff64748b), states: [Color(0xffe2e8f0), Color(0xffa5b4fc), Color(0xffd97706), Color(0xff2563eb), Color(0xff0d9488)]),
  );
  static const dark = Palette(
    bg: Color(0xff0f172a), card: Color(0xff1e293b), line: Color(0xff334155), dim: Color(0xff94a3b8), link: Color(0xff93c5fd), active: Color(0xfffbbf24),
    map: (card: Color(0xff1e293b), text: Color(0xff94a3b8), states: [Color(0xff334155), Color(0xff4c5a9e), Color(0xfffbbf24), Color(0xff60a5fa), Color(0xff2dd4bf)]),
  );
  static Palette of(BuildContext context) => Theme.of(context).extension<Palette>()!;

  @override
  Palette copyWith() => this;
  @override
  Palette lerp(Palette? other, double t) => t < .5 ? this : other ?? this;
}

ThemeData themeOf(Palette p, Brightness b) => ThemeData(
  brightness: b,
  scaffoldBackgroundColor: p.bg,
  extensions: [p],
  textTheme: Typography.material2021().black.apply(fontSizeFactor: 1, bodyColor: b == Brightness.dark ? Colors.white : const Color(0xff0f172a)),
);

/// A card with a title and what is at its right.
class Section extends StatelessWidget {
  const Section({super.key, required this.title, this.trailing, required this.child});
  final String title;
  final Widget? trailing;
  final Widget child;
  @override
  Widget build(BuildContext context) {
    final p = Palette.of(context);
    return Container(
      decoration: BoxDecoration(color: p.card, border: Border.all(color: p.line), borderRadius: BorderRadius.circular(8)),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
            child: Row(
              children: [
                Expanded(child: Text(title, style: const TextStyle(fontWeight: FontWeight.bold))),
                ?trailing,
              ],
            ),
          ),
          child,
        ],
      ),
    );
  }
}

/// A line of a table: what is first takes the room the rest leaves.
class Line extends StatelessWidget {
  const Line(this.cells, {super.key});
  final List<Widget> cells;
  @override
  Widget build(BuildContext context) => Container(
    decoration: BoxDecoration(border: Border(top: BorderSide(color: Palette.of(context).line))),
    padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 6),
    child: Row(spacing: 12, children: [Expanded(child: cells.first), ...cells.skip(1)]),
  );
}
