#!/bin/sh
# Builds ffi/target/libpreflate_ffi.a, the archive cgo.go links. Run by go generate.
set -eu
cd "$(dirname "$0")/ffi"
cargo build --release
# Rust's prebuilt std embeds LLVM bitcode on macOS, and cgo refuses objects that carry it.
# Xcode's bitcode_strip cannot rewrite archives, so use llvm-objcopy.
if [ "$(uname)" = Darwin ]; then
	objcopy=${LLVM_OBJCOPY:-$(brew --prefix llvm)/bin/llvm-objcopy}
	"$objcopy" --remove-section=__LLVM,__bitcode --remove-section=__LLVM,__cmdline \
		target/release/libpreflate_ffi.a target/libpreflate_ffi.a
else
	cp target/release/libpreflate_ffi.a target/libpreflate_ffi.a
fi
