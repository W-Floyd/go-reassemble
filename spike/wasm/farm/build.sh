#!/bin/sh
# Builds what a browser lends its cores with into OUT: HDiffPatch's in-memory diff, with zig, and the
# JavaScript around it.
#   spike/wasm/farm/build.sh OUT
set -eu
out=$(mkdir -p "$1" && cd "$1" && pwd)
cd "$(dirname "$0")"
hdp=../../../internal/hdiffpatch zstd=../../../internal/libzstd
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
set -- -target wasm32-wasi -mcpu=generic+simd128+bulk_memory -O3 -DNDEBUG -ffunction-sections -fdata-sections -I$hdp -I$zstd -D_CompressPlugin_zstd \
	-D_IS_USED_MULTITHREAD=0 -D_HPATCH_IS_USED_MULTITHREAD=0 -DIS_NOTICE_compress_canceled=0
n=0
for f in $hdp/up_*.c $hdp/libsais/*.c $zstd/zstd.c; do
	n=$((n + 1)); zig cc "$@" -c "$f" -o "$work/$n.o" || touch "$work/failed" &
done
for f in $hdp/up_*.cpp native/diff.cpp; do
	n=$((n + 1)); zig c++ "$@" -std=c++11 -fexceptions -Wno-nontrivial-memcall -c "$f" -o "$work/$n.o" || touch "$work/failed" &
done
wait
[ ! -e "$work/failed" ]
zig c++ -target wasm32-wasi -O3 -mexec-model=reactor -Wl,--gc-sections -Wl,--strip-all "$work"/*.o -o "$out/hdiff.wasm"
cp hdiff.js lend.js "$out/"
ls -l "$out"
