#!/bin/sh
# Builds dist/reassemble-<goos>-<goarch> for each target given, default this machine's:
#
#   scripts/dist.sh linux/amd64 linux/arm64 darwin/amd64 darwin/arm64
#
# Linux binaries are static: the Rust library is built for musl and zig cc and c++ compile
# the C and C++ (HDiffPatch) and link them, so any host with zig and rustup builds any of
# them. macOS binaries need a Mac's clang. LLVM's OpenMP runtime, which libsais threads with,
# is built from source (internal/hdiffpatch/omp/build.sh): cmake, ninja and python3.
# With -tests, each Linux target's test binaries are built too, as <package dir>/pkg.test,
# for running on the target (the Dockerfile's test stage does).
set -eu
cd "$(dirname "$0")/.."
tests=
if [ "${1:-}" = -tests ]; then
	tests=1
	shift
fi
[ $# -gt 0 ] || set -- "$(go env GOOS)/$(go env GOARCH)"
# The version reassemble --version prints: $VERSION, else git describe; without either, the
# commit Go records, which a build without .git (the Dockerfile's) has none of.
version=${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || true)}
stamp=
[ -n "$version" ] && stamp="-X github.com/W-Floyd/go-reassemble/cli.stamped=$version"
for target in "$@"; do
	goos=${target%/*} goarch=${target#*/}
	case $goarch in
	amd64) arch=x86_64 ;;
	arm64) arch=aarch64 ;;
	*) echo "dist.sh: unsupported architecture $goarch" >&2; exit 1 ;;
	esac
	case $goos in
	linux)
		LIBC=musl GOOS=$goos GOARCH=$goarch ops/preflate/build.sh
		# netgo and osusergo keep the C resolver and user lookups out of a static binary.
		# Rust's panics unwind (the FFI catches them) and musl has no unwinder: zig links
		# LLVM's.
		set -- -trimpath -tags=netgo,osusergo "-ldflags=-linkmode=external -extldflags=-static $stamp"
		# Go links with CXX once a package has C++: zig c++ brings its static libc++.
		export CC="zig cc -target $arch-linux-musl" CXX="zig c++ -target $arch-linux-musl" CGO_LDFLAGS=-lunwind
		;;
	darwin)
		GOOS=$goos GOARCH=$goarch ops/preflate/build.sh
		[ "$arch" = aarch64 ] && arch=arm64
		set -- -trimpath "-ldflags=$stamp"
		export CC="clang -arch $arch" CXX="clang++ -arch $arch" CGO_LDFLAGS=
		;;
	*) echo "dist.sh: unsupported OS $goos" >&2; exit 1 ;;
	esac
	export CGO_ENABLED=1 GOOS=$goos GOARCH=$goarch
	internal/hdiffpatch/omp/build.sh
	go build "$@" -o "dist/reassemble-$goos-$goarch" ./cmd/reassemble
	echo "dist/reassemble-$goos-$goarch"
	if [ -n "$tests" ] && [ "$goos" = linux ]; then
		for dir in $(go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.Dir}}{{end}}' ./...); do
			go test -c "$@" -o "$dir/pkg.test" "$dir"
		done
	fi
	unset CC CXX CGO_LDFLAGS CGO_ENABLED GOOS GOARCH
done
