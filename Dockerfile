# Stage 1: Build Claviger from source (fork with WebAuthn support)
# No --platform=$BUILDPLATFORM here: the stfoa-auth deployment builds this file with
# ACR remote build, which may not run BuildKit. Multi-arch builds run this stage per
# target platform instead (QEMU for arm64), and an unset TARGETARCH means the host's.
# Base images are pinned by the digest of the multi-arch index (U11, TDP-1047). To bump one:
#   docker buildx imagetools inspect golang:1.27-alpine   (use the top-level "Digest:", not a per-platform one)
FROM golang:1.27-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS builder

ARG VERSION=dev
# Optional build tags, e.g. GO_TAGS=kms_aws,kms_gcp for the AWS KMS / Google Cloud KMS key sources.
ARG GO_TAGS=""
ARG TARGETOS
ARG TARGETARCH

RUN apk add --no-cache git

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build \
    -tags "${GO_TAGS}" \
    -ldflags="-s -w -X github.com/doodlemania2/claviger.Version=${VERSION}" \
    -o /claviger \
    ./examples/base

# Stage 2: Download Litestream
FROM alpine:3@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS litestream

# The tarball is verified against a SHA-256 per architecture. Upstream publishes no checksum file for a release, so
# these were computed from the release assets of v0.3.13 (downloaded twice, same hash). When bumping
# LITESTREAM_VERSION, update both hashes: a stale value makes the build fail, which is the point.
ARG LITESTREAM_VERSION=0.3.13
ARG LITESTREAM_SHA256_AMD64=eb75a3de5cab03875cdae9f5f539e6aedadd66607003d9b1e7a9077948818ba0
ARG LITESTREAM_SHA256_ARM64=9585f5a508516bd66af2b2376bab4de256a5ef8e2b73ec760559e679628f2d59
ARG TARGETARCH

RUN set -eu; \
    arch="${TARGETARCH:-amd64}"; \
    case "$arch" in \
      amd64) sha="$LITESTREAM_SHA256_AMD64" ;; \
      arm64) sha="$LITESTREAM_SHA256_ARM64" ;; \
      *) echo "no Litestream checksum for architecture $arch" >&2; exit 1 ;; \
    esac; \
    wget -q "https://github.com/benbjohnson/litestream/releases/download/v${LITESTREAM_VERSION}/litestream-v${LITESTREAM_VERSION}-linux-${arch}.tar.gz" \
      -O /tmp/litestream.tar.gz; \
    echo "${sha}  /tmp/litestream.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/litestream.tar.gz -C /usr/local/bin; \
    chmod +x /usr/local/bin/litestream

# Stage 3: Runtime
FROM alpine:3@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

# flock (util-linux) confirms the outgoing replica has closed both databases
# before this one opens them — see acquire_single_writer in entrypoint.sh.
# Busybox ships a flock applet too; the util-linux package is the deterministic
# source of `-w SECS` on a file descriptor.
RUN apk update && apk add --no-cache ca-certificates tzdata wget flock && rm -rf /var/cache/apk/*

COPY --from=builder /claviger /usr/local/bin/claviger
# Compatibility: older entrypoints and ops tooling still exec /usr/local/bin/pocketbase.
RUN ln -s claviger /usr/local/bin/pocketbase
COPY --from=litestream /usr/local/bin/litestream /usr/local/bin/litestream

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

COPY litestream.yml /etc/litestream.yml

EXPOSE 8090

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
