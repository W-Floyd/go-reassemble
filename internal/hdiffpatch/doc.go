// Package hdiffpatch is HDiffPatch, compiled in through cgo, for deltas between large
// similar files: its in-memory diff (a suffix array over the old bytes) made smaller deltas
// than any zstd option on every real pair measured (docs/plan.md, Deltas).
//
// HDiffPatch/ is github.com/sisong/HDiffPatch at 06961361340085ddb2a551775dc402172b8ca67c
// (v5.1.3 and two commits, 2026-10-22), MIT (HDiffPatch/LICENSE), files unchanged. Vendored
// is what hdiffz's Makefile builds for diff and patch with MT=1 ZSTD=1 and every other
// option off: libHDiffPatch/HDiff (less match_inplace, the in-place patch), HPatch's
// patch.c and headers (hpatch_mt's header only: patching is single-threaded,
// _HPATCH_IS_USED_MULTITHREAD=0), HPatchLite (diff.cpp calls it), libParallel (the diff's
// threads), and the zstd plugins from compress_plugin_demo.h and decompress_plugin_demo.h,
// which fix the compress type a patch records ("zstd"). cgo compiles only a package's own
// directory, so each up_*.c(pp) includes one upstream source; hdp.cpp is the C face.
//
// zstd is internal/libzstd's (1.5.7), linked from there rather than vendored twice: Go
// links externally once a package leaves C symbols for another to define.
//
// The suffix array is libsais's, not HDiffPatch's divsufsort (sais.c says why): libsais/ is
// github.com/IlyaGrebnov/libsais v2.12.3 (9dfb327003f4fd62a649ff31e5538e7f7b734cba),
// Apache-2.0 (libsais/LICENSE), libsais.c, libsais64.c and their headers, unchanged.
package hdiffpatch
