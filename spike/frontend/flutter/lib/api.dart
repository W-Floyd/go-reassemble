import 'dart:convert';

import 'package:http/http.dart' as http;

class Task {
  Task.fromJson(Map<String, dynamic> j)
    : id = j['id'] as int,
      op = j['op'] as String,
      object = j['object'] as String,
      done = j['done'] as int,
      total = j['total'] as int,
      seconds = (j['seconds'] as num).toDouble(),
      left = (j['left'] as num).toDouble();
  final int id, done, total;
  final String op, object;
  final double seconds, left;
}

class WaitingFile {
  WaitingFile.fromJson(Map<String, dynamic> j) : name = j['name'] as String, size = j['size'] as int, state = j['state'] as String;
  final String name, state;
  final int size;
}

class Status {
  Status.fromJson(Map<String, dynamic> j)
    : paused = j['paused'] as bool,
      trash = j['trash'] as int,
      free = j['free'] as int,
      total = j['total'] as int,
      files = [for (final f in j['files'] as List) WaitingFile.fromJson(f as Map<String, dynamic>)],
      tasks = [for (final t in j['tasks'] as List) Task.fromJson(t as Map<String, dynamic>)];
  final bool paused;
  final int trash, free, total;
  final List<WaitingFile> files;
  final List<Task> tasks;
}

class Ref {
  Ref.fromJson(Map<String, dynamic> j) : name = j['name'] as String, id = j['id'] as String, size = j['size'] as int;
  final String name, id;
  final int size;
}

class RefDir {
  RefDir.fromJson(Map<String, dynamic> j)
    : dirs = (j['dirs'] as List).cast<String>(),
      refs = [for (final r in j['refs'] as List) Ref.fromJson(r as Map<String, dynamic>)];
  final List<String> dirs;
  final List<Ref> refs;
}

Future<Map<String, dynamic>> get(String path) async {
  final r = await http.get(Uri.base.resolve(path));
  if (r.statusCode != 200) throw Exception(r.body.trim());
  return jsonDecode(utf8.decode(r.bodyBytes)) as Map<String, dynamic>;
}

Future<void> post(String path) async {
  final r = await http.post(Uri.base.resolve(path), headers: {'Content-Type': 'application/json'}, body: '{}');
  if (r.statusCode != 200) throw Exception(r.body.trim());
}

String bytes(num n) {
  var i = 0;
  while (n >= 1000 && i < 4) {
    n /= 1000;
    i++;
  }
  return '${i > 0 ? n.toStringAsFixed(1) : n} ${const ['B', 'KB', 'MB', 'GB', 'TB'][i]}';
}

String lasts(double s) => s < 90 ? '${s.ceil()} s' : s < 5400 ? '${(s / 60).round()} min' : '${(s / 3600).toStringAsFixed(1)} h';

String grouped(int n) => n.toString().replaceAllMapped(RegExp(r'\B(?=(\d{3})+$)'), (_) => ',');
