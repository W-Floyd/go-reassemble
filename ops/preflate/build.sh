#!/bin/sh
# Builds ffi/target/<goos>_<goarch>/libpreflate_ffi.a, the archive cgo.go links, for GOOS and
# GOARCH (default: this machine's). On Linux, LIBC=musl builds it for a static binary.
# Run by go generate.
set -eu
cd "$(dirname "$0")/ffi"
goos=${GOOS:-$(go env GOOS)}
goarch=${GOARCH:-$(go env GOARCH)}
case $goos/$goarch in
darwin/arm64) triple=aarch64-apple-darwin ;;
darwin/amd64) triple=x86_64-apple-darwin ;;
linux/arm64) triple=aarch64-unknown-linux-${LIBC:-gnu} ;;
linux/amd64) triple=x86_64-unknown-linux-${LIBC:-gnu} ;;
*) echo "build.sh: no Rust target for $goos/$goarch" >&2; exit 1 ;;
esac
# A static library is an archive, not a link: building one for another platform needs only
# the target's std, no cross linker.
rustup target list --installed | grep -qx "$triple" || rustup target add "$triple"
cargo build --release --target "$triple"
built=${CARGO_TARGET_DIR:-target}/$triple/release/libpreflate_ffi.a
out=target/${goos}_${goarch}
mkdir -p "$out"
# Rust's prebuilt std embeds LLVM bitcode, and cgo refuses archives that carry it. Strip
# it with OBJCOPY: llvm-objcopy reads every format (Homebrew's llvm on macOS, where Xcode's
# bitcode_strip cannot rewrite archives); GNU objcopy for the target works on Linux.
if [ -z "${OBJCOPY:-}" ]; then
	cross=$(echo "$triple" | sed 's/-unknown-linux-.*/-linux-gnu/')-objcopy
	if command -v brew >/dev/null; then
		OBJCOPY=$(brew --prefix llvm)/bin/llvm-objcopy
	elif command -v "$cross" >/dev/null; then
		OBJCOPY=$cross # Debian's binutils-<arch>-linux-gnu
	else
		OBJCOPY=objcopy
	fi
fi
if [ "$goos" = darwin ]; then
	sections="--remove-section=__LLVM,__bitcode --remove-section=__LLVM,__cmdline"
else
	sections="--remove-section=.llvmbc --remove-section=.llvmcmd"
fi
# shellcheck disable=SC2086
"$OBJCOPY" $sections "$built" "$out/libpreflate_ffi.a"
# Go's build cache does not hash archives named in LDFLAGS: without a source change, a
# rebuilt library is not relinked. The file name's suffix limits it to its platform.
sum=$(shasum -a 256 "$out/libpreflate_ffi.a" | cut -d' ' -f1)
printf 'package preflate\n\nconst libSum = "%s"\n' "$sum" > "../libsum_${goos}_${goarch}.go"
