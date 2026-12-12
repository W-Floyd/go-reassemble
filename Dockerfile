# Builds reassemble for Linux, amd64 or arm64, from either:
#
#   docker buildx build --platform linux/amd64 --target export -o dist .   # dist/reassemble
#   docker buildx build --platform linux/amd64 --target test .            # go test ./...
#   docker buildx build --platform linux/amd64 -t reassemble .            # runtime image
#
# The build stage runs on the host's own platform and cross-compiles: rustc crashes under
# QEMU, and native is much faster. Rust needs only the target's std to make a static
# library; Go's cgo link uses Debian's cross gcc. Only the test stage runs as the target.

ARG GO_VERSION=1.27.4

FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
		gcc-x86-64-linux-gnu libc6-dev-amd64-cross \
		gcc-aarch64-linux-gnu libc6-dev-arm64-cross \
	&& rm -rf /var/lib/apt/lists/*
# The ffi crate's rust-toolchain pins the version; this only installs rustup to fetch it.
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
ENV PATH=/root/.cargo/bin:$PATH
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
ARG TARGETOS TARGETARCH
# Cargo's own build directory is a cache; build.sh copies the library out of it.
ENV CARGO_TARGET_DIR=/cargo-target
RUN case $TARGETARCH in \
		amd64) echo x86_64-linux-gnu ;; \
		arm64) echo aarch64-linux-gnu ;; \
		*) echo "no C cross toolchain for $TARGETARCH" >&2; exit 1 ;; \
	esac >/cross
RUN --mount=type=cache,target=/root/.cargo/registry \
	--mount=type=cache,target=/root/.cargo/git \
	--mount=type=cache,target=/cargo-target \
	OBJCOPY=$(cat /cross)-objcopy GOOS=$TARGETOS GOARCH=$TARGETARCH ./ops/preflate/build.sh
RUN --mount=type=cache,target=/go/pkg/mod \
	--mount=type=cache,target=/root/.cache/go-build \
	CGO_ENABLED=1 CC=$(cat /cross)-gcc GOOS=$TARGETOS GOARCH=$TARGETARCH \
		go build -trimpath -o /out/reassemble ./cmd/reassemble

# Runs as the target platform, emulated if it is not the host's.
FROM golang:${GO_VERSION}-bookworm AS test
# Test fixtures build ext4 images with mke2fs.
RUN apt-get update && apt-get install -y --no-install-recommends e2fsprogs && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY --from=build /src /src
RUN --mount=type=cache,target=/go/pkg/mod \
	--mount=type=cache,target=/root/.cache/go-build \
	CGO_ENABLED=1 go test -count=1 ./...

FROM scratch AS export
COPY --from=build /out/reassemble /reassemble

FROM debian:bookworm-slim
COPY --from=build /out/reassemble /usr/local/bin/reassemble
ENTRYPOINT ["reassemble"]
