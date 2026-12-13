#!/bin/sh
# Builds target/<goos>_<goarch>/libomp.a and libsais.a, the archives hdiffpatch links, for
# GOOS and GOARCH (default: this machine's) with CC and CXX (default: cc and c++). libomp
# is LLVM's OpenMP runtime, built from source so a static build needs no system one;
# libsais (../libsais) is compiled here with OpenMP because cgo refuses -Xpreprocessor,
# which Apple's clang needs for it. Needs git, cmake, ninja and python3; the LLVM sources
# are cached under ~/.cache/reassemble. Run by go generate and dist.sh.
set -eu
cd "$(dirname "$0")"
goos=${GOOS:-$(go env GOOS)}
goarch=${GOARCH:-$(go env GOARCH)}
cc=${CC:-cc}
cxx=${CXX:-c++}
out=$PWD/target/${goos}_${goarch}
llvm=llvmorg-22.1.8
llvm_commit=ca7933e47d3a3451d81e72ac174dcb5aa28b59d1
src=${XDG_CACHE_HOME:-$HOME/.cache}/reassemble/llvm-$llvm_commit
# Rebuilt only when the compiler, LLVM or libsais change.
stamp="$cc|$cxx|$llvm_commit|$(cat build.sh ../libsais/* | shasum -a 256 | cut -d' ' -f1)"
if [ -f "$out/stamp" ] && [ "$(cat "$out/stamp")" = "$stamp" ] && [ -f "../ompsum_${goos}_${goarch}.go" ]; then
	exit 0
fi
if [ ! -d "$src/openmp" ]; then
	rm -rf "$src.tmp"
	git -c advice.detachedHead=false clone -q --depth 1 --filter=blob:none --sparse --branch "$llvm" https://github.com/llvm/llvm-project "$src.tmp"
	[ "$(git -C "$src.tmp" rev-parse HEAD)" = "$llvm_commit" ] || { echo "build.sh: $llvm is not $llvm_commit" >&2; exit 1; }
	git -C "$src.tmp" sparse-checkout set openmp cmake llvm/cmake
	mv "$src.tmp" "$src"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
case $cc in
zig*)
	# cmake takes one program for each; zig's ar and ranlib are subcommands.
	printf '#!/bin/sh\nexec zig ar "$@"\n' >"$work/ar"
	printf '#!/bin/sh\nexec zig ranlib "$@"\n' >"$work/ranlib"
	chmod +x "$work/ar" "$work/ranlib"
	ar="$work/ar" ranlib="$work/ranlib"
	openmp=-fopenmp
	;;
*)
	ar=$(command -v ar) ranlib=$(command -v ranlib)
	openmp=-fopenmp
	if [ "$goos" = darwin ]; then openmp="-Xpreprocessor -fopenmp"; fi
	;;
esac
system=
if [ "$goos" = linux ]; then
	case $goarch in amd64) proc=x86_64 ;; arm64) proc=aarch64 ;; esac
	system="-DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR=$proc"
fi
# shellcheck disable=SC2086
CC=$cc CXX=$cxx ASM=$cc cmake -S "$src/openmp" -B "$work/omp" -G Ninja $system \
	-DCMAKE_BUILD_TYPE=Release -DCMAKE_AR="$ar" -DCMAKE_RANLIB="$ranlib" \
	-DOPENMP_STANDALONE_BUILD=ON -DLIBOMP_ENABLE_SHARED=OFF -DLIBOMP_OMPT_SUPPORT=OFF \
	-DOPENMP_ENABLE_LIBOMPTARGET=OFF -DOPENMP_ENABLE_OMPT_TOOLS=OFF -DLIBOMP_USE_HWLOC=OFF \
	-DLIBOMP_INSTALL_ALIASES=OFF >"$work/cmake.log" 2>&1 || { cat "$work/cmake.log" >&2; exit 1; }
ninja -C "$work/omp" omp >"$work/ninja.log" 2>&1 || { cat "$work/ninja.log" >&2; exit 1; }
mkdir -p "$out"
cp "$work/omp/runtime/src/libomp.a" "$out/libomp.a"
# shellcheck disable=SC2086
$cc -O3 -DNDEBUG -DLIBSAIS_OPENMP $openmp -I"$work/omp/runtime/src" -c ../libsais/libsais.c -o "$work/libsais.o"
# shellcheck disable=SC2086
$cc -O3 -DNDEBUG -DLIBSAIS_OPENMP $openmp -I"$work/omp/runtime/src" -c ../libsais/libsais64.c -o "$work/libsais64.o"
rm -f "$out/libsais.a"
"$ar" qc "$out/libsais.a" "$work/libsais.o" "$work/libsais64.o"
"$ranlib" "$out/libsais.a"
# Go's build cache does not hash archives named in LDFLAGS: without a source change, a
# rebuilt one is not relinked. The file name's suffix limits it to its platform.
sum=$(cat "$out/libomp.a" "$out/libsais.a" | shasum -a 256 | cut -d' ' -f1)
printf 'package hdiffpatch\n\nconst ompSum = "%s"\n' "$sum" >"../ompsum_${goos}_${goarch}.go"
printf '%s' "$stamp" >"$out/stamp"
