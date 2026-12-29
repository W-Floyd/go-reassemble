# Builds a static reassemble for Linux, amd64 or arm64, from either:
#
#   docker buildx build --platform linux/amd64 --target export -o dist .   # dist/reassemble
#   docker buildx build --platform linux/amd64 --target test .            # its tests, run
#   docker buildx build --platform linux/amd64 -t reassemble .            # runtime image
#
# The build stage runs on the host's own platform and cross-compiles with scripts/dist.sh,
# as a local build does: rustc crashes under QEMU, and native is much faster. The test
# stage runs the static test binaries as the target platform, emulated if it is not the
# host's.

ARG GO_VERSION=1.27.4

FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-bookworm AS build
# binutils only, for objcopy: build.sh strips bitcode from the Rust archive. cmake, ninja and
# python3 build LLVM's OpenMP runtime (internal/hdiffpatch/omp/build.sh).
RUN apt-get update && apt-get install -y --no-install-recommends \
		binutils-x86-64-linux-gnu binutils-aarch64-linux-gnu xz-utils cmake ninja-build python3 \
	&& rm -rf /var/lib/apt/lists/*
ARG ZIG_VERSION=0.17.1
ARG BUILDARCH
RUN case $BUILDARCH in \
		amd64) arch=x86_64 sum=3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a ;; \
		arm64) arch=aarch64 sum=a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795 ;; \
		*) echo "no zig for $BUILDARCH" >&2; exit 1 ;; \
	esac \
	&& curl -sSfL -o /tmp/zig.tar.xz https://ziglang.org/download/$ZIG_VERSION/zig-$arch-linux-$ZIG_VERSION.tar.xz \
	&& echo "$sum  /tmp/zig.tar.xz" | sha256sum -c - \
	&& mkdir /opt/zig && tar -xJf /tmp/zig.tar.xz -C /opt/zig --strip-components=1 && rm /tmp/zig.tar.xz
# The ffi crate's rust-toolchain pins the version; this only installs rustup to fetch it.
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
ENV PATH=/root/.cargo/bin:/opt/zig:$PATH
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
ARG TARGETOS TARGETARCH
# .git stays out of the context: pass the version, e.g. --build-arg VERSION=$(git describe --tags --always --dirty).
ARG VERSION
# Cargo's own build directory is a cache; build.sh copies the library out of it.
ENV CARGO_TARGET_DIR=/cargo-target
RUN --mount=type=cache,target=/root/.cargo/registry \
	--mount=type=cache,target=/root/.cargo/git \
	--mount=type=cache,target=/cargo-target \
	--mount=type=cache,target=/go/pkg/mod \
	--mount=type=cache,target=/root/.cache/go-build \
	--mount=type=cache,target=/root/.cache/zig \
	--mount=type=cache,target=/root/.cache/reassemble \
	scripts/dist.sh -tests $TARGETOS/$TARGETARCH \
	&& mkdir /out && cp dist/reassemble-$TARGETOS-$TARGETARCH /out/reassemble

FROM debian:bookworm-slim AS test
# Test fixtures build ext4 images with mke2fs and EROFS ones with mkfs.erofs, and compress with
# the system gzip.
RUN apt-get update && apt-get install -y --no-install-recommends e2fsprogs erofs-utils gzip && rm -rf /var/lib/apt/lists/*
COPY --from=build /src /src
RUN set -e; for t in $(find /src -name pkg.test); do (cd "$(dirname "$t")" && ./pkg.test -test.count=1); done

FROM scratch AS export
COPY --from=build /out/reassemble /reassemble

FROM scratch
COPY --from=build /out/reassemble /reassemble
ENTRYPOINT ["/reassemble"]
