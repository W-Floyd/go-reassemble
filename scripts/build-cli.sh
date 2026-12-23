#!/bin/sh
# Builds a reassemble command with a consumer's own ops and analyzers:
#
#   scripts/build-cli.sh --with example.com/ops@v1.2.0 -o mytool
#   scripts/build-cli.sh --with example.com/ops=../ops -o mytool   # a checkout
#   scripts/build-cli.sh --main ../mytool -o mytool                # a main package of its own
#
#   --with PKG[@VERSION|=DIR]  a package exporting Register(*reassemble.Registry) error, which
#                              adds its ops and analyzers; repeat for more
#   --main DIR                 build this main package, which calls cli.Main, instead
#   --name NAME                the command's name (default: -o's, less its target's suffix)
#   -o FILE                    what to write (default: dist/NAME-GOOS-GOARCH)
#   --target GOOS/GOARCH       default: this machine's; Linux binaries are static
#   --ref REF                  build with go-reassemble at this tag, branch or commit, fetched
#                              to ~/.cache/reassemble (default: this checkout as it is)
#   --prebuilt                 link the native libraries the last build of the target left
#
# go get cannot give a consumer a build: cgo links Rust and C libraries no commit holds. This
# builds them as scripts/dist.sh does, and needs what it needs: rustup, cmake, ninja, python3,
# and zig for Linux or clang for macOS. $VERSION is the version the command prints (default:
# the --with packages').
set -eu
fail() { echo "build-cli.sh: $*" >&2; exit 1; }
usage() { sed -n '2,/^set -eu/{/^#/s/^# \{0,1\}//p;}' "$0"; }
abs() { case $1 in /*) echo "$1" ;; *) echo "$PWD/$1" ;; esac; }

module=github.com/W-Floyd/go-reassemble
lib=$(cd "$(dirname "$0")/.." && pwd)
withs='' main='' name='' out='' ref='' prebuilt=''
target=$(go env GOHOSTOS)/$(go env GOHOSTARCH)
while [ $# -gt 0 ]; do
	case $1 in
	-h | --help) usage; exit 0 ;;
	--prebuilt) prebuilt=-prebuilt; shift; continue ;;
	--with | --main | --name | --target | --ref | -o) [ $# -gt 1 ] || fail "$1 needs a value" ;;
	*) usage >&2; fail "unknown argument $1" ;;
	esac
	case $1 in
	--with) withs="$withs$2
" ;;
	--main) main=$(cd "$2" && pwd) ;;
	--name) name=$2 ;;
	--target) target=$2 ;;
	--ref) ref=$2 ;;
	-o) out=$(abs "$2") ;;
	esac
	shift 2
done
[ -n "$withs" ] || [ -n "$main" ] || fail "nothing to add: give --with or --main"
[ -z "$withs" ] || [ -z "$main" ] || fail "--main registers its own ops: --with is for a generated one"
[ -z "$name" ] || [ -z "$main" ] || fail "--main names itself (cli.WithName)"
suffix=-$(echo "$target" | tr / -)
if [ -z "$name" ]; then
	if [ -n "$out" ]; then name=$(basename "$out" "$suffix"); else name=$(basename "${main:-reassemble}"); fi
fi
case $name in *[!A-Za-z0-9._-]*) fail "name $name: want letters, digits, '.', '_' and '-'" ;; esac
[ -n "$out" ] || out=$PWD/dist/$name$suffix
mkdir -p "$(dirname "$out")"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [ -n "$ref" ]; then
	cache=${XDG_CACHE_HOME:-$HOME/.cache}/reassemble
	git=$cache/src.git
	[ -d "$git" ] || git init -q --bare "$git"
	git --git-dir="$git" fetch -q --depth 1 "${REASSEMBLE_REPO:-https://$module}" "$ref"
	commit=$(git --git-dir="$git" rev-parse 'FETCH_HEAD^{commit}')
	lib=$cache/src-$commit
	if [ ! -d "$lib" ]; then
		new=$(mktemp -d "$cache/src.XXXXXX")
		git --git-dir="$git" archive "$commit" | tar -x -C "$new"
		mv "$new" "$lib"
	fi
	grep -q '^func WithName' "$lib"/cli/*.go || fail "go-reassemble $ref is older than this script needs"
	libversion=$ref
else
	libversion=$(git -C "$lib" describe --tags --always --dirty 2>/dev/null || true)
fi

export GOWORK=off
version=${VERSION:-}
if [ -n "$main" ]; then
	root=$(dirname "$(cd "$main" && go env GOMOD)")
	[ -f "$root/go.mod" ] || fail "$main is in no module"
	cp "$root/go.mod" "$work/go.mod"
	cat "$lib/go.sum" "$root/go.sum" 2>/dev/null | sort -u >"$work/go.sum"
	[ -n "$version" ] || version=$(git -C "$main" describe --tags --always --dirty 2>/dev/null || true)
	app=$main
	(cd "$work" && go mod edit -replace "$module=$lib")
else
	app=$work
	cp "$lib/go.sum" "$work/go.sum"
	(cd "$work" && go mod init "$name" 2>/dev/null && go mod edit -require "$module@v0.0.0" -replace "$module=$lib")
	n=0 imports='' calls='' versions=''
	oldifs=$IFS
	IFS='
'
	for w in $withs; do
		IFS=$oldifs
		n=$((n + 1))
		case $w in
		*=*)
			pkg=${w%%=*} dir=$(cd "${w#*=}" && pwd)
			mod=$(cd "$dir" && go list -m)
			root=$(cd "$dir" && go list -m -f '{{.Dir}}')
			(cd "$work" && go mod edit -require "$mod@v0.0.0" -replace "$mod=$root")
			[ ! -f "$root/go.sum" ] || { sort -u "$work/go.sum" "$root/go.sum" >"$work/sum" && mv "$work/sum" "$work/go.sum"; }
			v=$pkg@$(git -C "$dir" describe --tags --always --dirty 2>/dev/null || echo local)
			;;
		"$module"/*@*) fail "$w: --ref chooses go-reassemble's version" ;;
		"$module"/*) pkg=$w v=$w ;;
		*)
			pkg=${w%%@*}
			case $w in *@*) ;; *) w=$w@latest ;; esac
			(cd "$work" && go get "$w")
			v=$pkg@$(cd "$work" && go list -f '{{.Module.Version}}' "$pkg")
			;;
		esac
		case $pkg in *[!A-Za-z0-9._~/-]*) fail "$pkg is no import path" ;; esac
		imports="$imports	ext$n \"$pkg\"
"
		calls="$calls		{\"$pkg\", ext$n.Register},
"
		versions=${versions:+$versions,}$v
	done
	IFS=$oldifs
	[ -n "$version" ] || version=$versions
	cat >"$work/main.go" <<EOF
// Generated by go-reassemble's scripts/build-cli.sh.
package main

import (
	"fmt"
	"os"

	reassemble "$module"
	"$module/builtin"
	"$module/cli"
	_ "$module/mimalloc"

$imports)

func main() {
	reg := builtin.Registry()
	for _, ext := range []struct {
		pkg      string
		register func(*reassemble.Registry) error
	}{
$calls	} {
		if err := ext.register(reg); err != nil {
			fmt.Fprintf(os.Stderr, "$name: %s: %v\n", ext.pkg, err)
			os.Exit(1)
		}
	}
	cli.Main(reg, cli.WithName("$name"))
}
EOF
fi
case $version in *[[:space:]\'\"]*) fail "version $version has a space or quote" ;; esac
# shellcheck disable=SC2086
APP_VERSION=$version VERSION=$libversion "$lib/scripts/dist.sh" $prebuilt -C "$app" -modfile "$work/go.mod" -o "$out" "$target"
