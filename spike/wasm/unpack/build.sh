#!/bin/sh
# Builds the browser's side of a parcel into OUT: unpack.wasm (Go), preflate.wasm (Rust),
# zlib.wasm (C, by zig) and the JavaScript around them.
#   spike/wasm/unpack/build.sh OUT
set -eu
out=$(mkdir -p "$1" && cd "$1" && pwd)
cd "$(dirname "$0")/../../.."
here=spike/wasm/unpack

GOOS=js GOARCH=wasm go build -trimpath -ldflags='-s -w' -o "$out/unpack.wasm" ./$here
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" $here/worker.js $here/native.js $here/blobs.js "$out/"

(cd ops/preflate/ffi && cargo rustc --release --locked --lib --crate-type cdylib --target wasm32-unknown-unknown --target-dir "$out/.cargo")
cp "$out/.cargo/wasm32-unknown-unknown/release/preflate_ffi.wasm" "$out/preflate.wasm"

# The C in zlib.go's preamble, its functions exported.
sed -n '/^\/\*$/,/^\*\/$/p' internal/zlib/zlib.go | sed -e '/^\/\*$/d' -e '/^\*\/$/d' -e '/^#cgo/d' -e 's/^static //' >"$out/.zlib_shim.c"
zig cc -target wasm32-wasi -mexec-model=reactor -O3 -DHAVE_UNISTD_H -Iinternal/zlib -o "$out/zlib.wasm" "$out/.zlib_shim.c" \
	internal/zlib/adler32.c internal/zlib/crc32.c internal/zlib/deflate.c internal/zlib/inffast.c internal/zlib/inflate.c \
	internal/zlib/inftrees.c internal/zlib/trees.c internal/zlib/zutil.c \
	-Wl,--export=malloc,--export=free,--export=zs_new,--export=zs_free,--export=zs_each,--export=zs_feed,--export=zs_bound -Wl,--strip-all
ls -l "$out"/*.wasm
