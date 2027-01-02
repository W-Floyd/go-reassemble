#!/bin/sh
# Builds the browser's side of a parcel into OUT: unpack.wasm (Go), preflate.wasm (Rust)
# and the JavaScript around them.
#   spike/wasm/unpack/build.sh OUT
set -eu
out=$(mkdir -p "$1" && cd "$1" && pwd)
cd "$(dirname "$0")/../../.."
here=spike/wasm/unpack

GOOS=js GOARCH=wasm go build -trimpath -ldflags='-s -w' -o "$out/unpack.wasm" ./$here
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" $here/worker.js $here/native.js $here/blobs.js "$out/"

(cd ops/preflate/ffi && cargo rustc --release --locked --lib --crate-type cdylib --target wasm32-unknown-unknown --target-dir "$out/.cargo")
cp "$out/.cargo/wasm32-unknown-unknown/release/preflate_ffi.wasm" "$out/preflate.wasm"

ls -l "$out"/*.wasm
