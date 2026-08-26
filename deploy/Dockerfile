# KernelLens — Multi-Stage Docker Build
#
# Stage 1 (builder): has clang, Go, and kernel headers — compiles the eBPF
#   C program into Go bindings, then builds the Go binary.
# Stage 2 (runtime): just the static binary + kernel headers for syscall
#   name resolution at runtime.
#
# Build:
#   docker build -f deploy/Dockerfile -t kernellens .
#
# Run (requires --privileged for BPF access):
#   docker run --rm --privileged kernellens
#   docker run --rm --privileged kernellens --format json --sample-rate 10
#
# Why --privileged?
#   eBPF requires CAP_BPF + CAP_PERFMON + access to /sys/kernel/btf/vmlinux.
#   --privileged is the simplest way; for production, use:
#     --cap-add BPF --cap-add PERFMON --cap-add SYS_RESOURCE \
#     -v /sys/kernel/btf:/sys/kernel/btf:ro

# ── Stage 1: Builder ────────────────────────────────────────────────────
FROM golang:1.22-bookworm AS builder

# Install eBPF build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    clang \
    llvm \
    libbpf-dev \
    linux-headers-generic \
    linux-libc-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# Cache Go module downloads
COPY go.mod go.sum ./
RUN go mod download

# Copy source and build
COPY . .

# Generate eBPF bindings and build the binary
ARG VERSION=docker
ARG COMMIT=unknown
RUN go generate ./... && \
    go build -ldflags "-X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    -o /kernellens .

# ── Stage 2: Runtime ────────────────────────────────────────────────────
FROM debian:bookworm-slim

# Install kernel headers for runtime syscall name resolution.
# This is the only runtime dependency — KernelLens parses
# /usr/include/<arch>/asm/unistd_64.h at startup.
RUN apt-get update && apt-get install -y --no-install-recommends \
    linux-libc-dev \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /kernellens /usr/local/bin/kernellens

# Default: text format, stats every 30s
ENTRYPOINT ["kernellens"]
CMD ["--stats-interval", "30s"]
