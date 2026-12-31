import 'dart:async';

import 'package:flutter/material.dart';
import 'package:web/web.dart' as web;

import 'api.dart';
import 'strip_map.dart';
import 'theme.dart';

void main() => runApp(const App());

class App extends StatelessWidget {
  const App({super.key});
  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'reassemble mount',
    theme: themeOf(Palette.light, Brightness.light),
    darkTheme: themeOf(Palette.dark, Brightness.dark),
    debugShowCheckedModeBanner: false,
    onGenerateInitialRoutes: (name) => [_route(name)],
    onGenerateRoute: (s) => _route(s.name ?? '/'),
  );

  static Route<void> _route(String name) {
    final uri = Uri.parse(name), browsing = uri.path == '/browse';
    return PageRouteBuilder(
      settings: RouteSettings(name: name),
      pageBuilder: (context, _, _) => Shell(browsing: browsing, child: browsing ? BrowsePage(prefix: uri.queryParameters['in'] ?? '') : const StatusPage()),
    );
  }
}

class Shell extends StatelessWidget {
  const Shell({super.key, required this.browsing, required this.child});
  final bool browsing;
  final Widget child;
  @override
  Widget build(BuildContext context) {
    final p = Palette.of(context);
    Widget tab(String name, String to, bool on) => TextButton(
      style: TextButton.styleFrom(backgroundColor: on ? p.line : null),
      onPressed: () => Navigator.of(context).pushReplacementNamed(to),
      child: Text(name),
    );
    return Scaffold(
      body: SelectionArea(
        child: Column(
          children: [
            Container(
              color: p.card,
              padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 10),
              child: Row(spacing: 16, children: [const Text('reassemble mount', style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold)), tab('Status', '/', !browsing), tab('Browse', '/browse', browsing)]),
            ),
            Expanded(
              child: Center(
                child: ConstrainedBox(constraints: const BoxConstraints(maxWidth: 1152), child: child),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class StatusPage extends StatefulWidget {
  const StatusPage({super.key});
  @override
  State<StatusPage> createState() => _StatusPageState();
}

class _StatusPageState extends State<StatusPage> {
  Status? _status;
  String _error = '';
  late final Timer _timer;

  @override
  void initState() {
    super.initState();
    _refresh();
    _timer = Timer.periodic(const Duration(milliseconds: 1500), (_) {
      if (!web.document.hidden) _refresh();
    });
  }

  @override
  void dispose() {
    _timer.cancel();
    super.dispose();
  }

  Future<void> _try(Future<void> Function() what) async {
    var error = '';
    try {
      await what();
    } catch (e) {
      error = '$e';
    }
    if (mounted) setState(() => _error = error);
  }

  Future<void> _refresh() => _try(() async => _status = Status.fromJson(await get('/api/mount')));
  Future<void> _pause() => _try(() async {
    await post(_status!.paused ? '/api/mount/resume' : '/api/mount/pause');
    await _refresh();
  });

  @override
  Widget build(BuildContext context) {
    final s = _status, p = Palette.of(context);
    Widget stat(String v, String l) => Expanded(
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [Text(v, style: const TextStyle(fontSize: 18, fontWeight: FontWeight.bold)), Text(l, style: TextStyle(color: p.dim))]),
    );
    return ListView(
      padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 20),
      children: [
        if (_error.isNotEmpty) Text(_error, style: TextStyle(color: Theme.of(context).colorScheme.error)),
        if (s != null) ...[
          Section(
            title: s.paused ? 'Paused' : 'Storing files',
            trailing: OutlinedButton(onPressed: _pause, child: Text(s.paused ? 'Resume' : 'Pause')),
            child: Padding(padding: const EdgeInsets.all(14), child: Row(children: [stat(bytes(s.trash), 'in trash'), stat(bytes(s.free), 'free of ${bytes(s.total)}')])),
          ),
          for (final t in s.tasks)
            Padding(
              key: ValueKey(t.id),
              padding: const EdgeInsets.symmetric(vertical: 16),
              child: Section(
                title: 'Working on',
                child: Column(
                  children: [
                    StripMap(row: t.id),
                    Line([
                      Text('${t.op} ${t.object}   ${bytes(t.done)} of ${bytes(t.total)}'),
                      Text('about ${lasts(t.left)} left · ${lasts(t.seconds)}'),
                    ]),
                  ],
                ),
              ),
            ),
          Section(
            title: 'Files not stored yet',
            child: Column(children: [for (final f in s.files) Line([Text(f.name), Text(bytes(f.size)), Text(f.state, style: TextStyle(color: p.dim))])]),
          ),
        ],
      ],
    );
  }
}

class BrowsePage extends StatefulWidget {
  const BrowsePage({super.key, required this.prefix});
  final String prefix;
  @override
  State<BrowsePage> createState() => _BrowsePageState();
}

class _BrowsePageState extends State<BrowsePage> {
  late final Future<RefDir> _list = get('/api/refs?prefix=${Uri.encodeQueryComponent(widget.prefix)}').then(RefDir.fromJson);
  String _filter = '';

  @override
  Widget build(BuildContext context) {
    final p = Palette.of(context), in_ = widget.prefix;
    Widget link(String text, VoidCallback go) => InkWell(
      onTap: go,
      child: Text(text, style: TextStyle(color: p.link, decoration: TextDecoration.underline)),
    );
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 20),
      child: Section(
        title: in_.isEmpty ? 'The store' : in_,
        trailing: SizedBox(
          width: 220,
          child: TextField(decoration: const InputDecoration(hintText: 'Filter', isDense: true), onChanged: (v) => setState(() => _filter = v)),
        ),
        child: FutureBuilder(
          future: _list,
          builder: (context, got) {
            if (got.hasError) return Text('${got.error}');
            final dirs = got.data?.dirs ?? const [], refs = [...?got.data?.refs.where((r) => r.name.contains(_filter))];
            return SizedBox(
              height: MediaQuery.sizeOf(context).height - 170,
              child: ListView.builder(
                itemCount: dirs.length + refs.length,
                itemBuilder: (context, i) {
                  if (i < dirs.length) {
                    final to = in_.isEmpty ? dirs[i] : '$in_/${dirs[i]}';
                    return Line([link('${dirs[i]}/', () => Navigator.of(context).pushNamed(Uri(path: '/browse', queryParameters: {'in': to}).toString()))]);
                  }
                  final r = refs[i - dirs.length];
                  return Line([link(r.name.substring(in_.isEmpty ? 0 : in_.length + 1), () => web.window.open('/api/objects/${r.id}/content', '_self')), Text(bytes(r.size), style: TextStyle(color: p.dim))]);
                },
              ),
            );
          },
        ),
      ),
    );
  }
}
