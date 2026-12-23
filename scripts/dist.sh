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
#
# scripts/build-cli.sh builds a consumer's command with it: -C DIR is the main package to
# build in place of cmd/reassemble, whose module's requirements are in -modfile FILE, -o the
# file to write, and $APP_VERSION its version. -prebuilt links the native libraries the last
# build of the target left.
set -eu
cd "$(dirname "$0")/.."
tests='' app='' modfile='' out='' prebuilt=''
while :; do
	case ${1:-} in
	-tests) tests=1 ;;
	-prebuilt) prebuilt=1 ;;
	-C) app=$2; shift ;;
	-modfile) modfile=$2; shift ;;
	-o) out=$2; shift ;;
	*) break ;;
	esac
	shift
done
[ $# -gt 0 ] || set -- "$(go env GOOS)/$(go env GOARCH)"
# The version reassemble --version prints: $VERSION, else git describe; without either, the
# commit Go records, which a build without .git (the Dockerfile's) has none of.
version=${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || true)}
stamp=
cli=github.com/W-Floyd/go-reassemble/cli
if [ -n "$app" ]; then
	stamp="-X $cli.stamped=${APP_VERSION:-} -X $cli.library=$version"
elif [ -n "$version" ]; then
	stamp="-X $cli.stamped=$version"
fi
for target in "$@"; do
	goos=${target%/*} goarch=${target#*/}
	case $goarch in
	amd64) arch=x86_64 ;;
	arm64) arch=aarch64 ;;
	*) echo "dist.sh: unsupported architecture $goarch" >&2; exit 1 ;;
	esac
	case $goos in
	linux)
		[ -n "$prebuilt" ] || LIBC=musl GOOS=$goos GOARCH=$goarch ops/preflate/build.sh
		# netgo and osusergo keep the C resolver and user lookups out of a static binary.
		# Rust's panics unwind (the FFI catches them) and musl has no unwinder: zig links
		# LLVM's.
		set -- -trimpath -tags=netgo,osusergo "-ldflags=-linkmode=external -extldflags=-static $stamp"
		# Go links with CXX once a package has C++: zig c++ brings its static libc++.
		export CC="zig cc -target $arch-linux-musl" CXX="zig c++ -target $arch-linux-musl" CGO_LDFLAGS=-lunwind
		;;
	darwin)
		[ -n "$prebuilt" ] || GOOS=$goos GOARCH=$goarch ops/preflate/build.sh
		[ "$arch" = aarch64 ] && arch=arm64
		set -- -trimpath "-ldflags=$stamp"
		export CC="clang -arch $arch" CXX="clang++ -arch $arch" CGO_LDFLAGS=
		;;
	*) echo "dist.sh: unsupported OS $goos" >&2; exit 1 ;;
	esac
	export CGO_ENABLED=1 GOOS=$goos GOARCH=$goarch
	[ -n "$prebuilt" ] || internal/hdiffpatch/omp/build.sh
	if [ -n "$app" ]; then
		# -mod=mod writes what the build needs to the copy of go.mod, not to the consumer's.
		GOWORK=off go build -C "$app" -mod=mod "-modfile=$modfile" "$@" -o "$out" .
		echo "$out"
	else
		go build "$@" -o "dist/reassemble-$goos-$goarch" ./cmd/reassemble
		echo "dist/reassemble-$goos-$goarch"
	fi
	if [ -n "$tests" ] && [ "$goos" = linux ]; then
		for dir in $(go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.Dir}}{{end}}' ./...); do
			go test -c "$@" -o "$dir/pkg.test" "$dir"
		done
	fi
	unset CC CXX CGO_LDFLAGS CGO_ENABLED GOOS GOARCH
done
