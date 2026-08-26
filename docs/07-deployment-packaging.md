# Production Readiness #7: Deployment & Packaging

## Problem

KernelLens is a production-grade tool now — but deploying it is still `go generate && go build && sudo ./kernellens --format json --metrics :9090 --sample-rate 10 --stats-interval 10s`. That's:

1. **No build reproducibility** — no version tracking, no way to know which commit is running.
2. **Too many flags** — production config shouldn't live in someone's shell history.
3. **No daemon support** — you can't close your terminal without killing the tool.
4. **No container story** — building eBPF tools in Docker is non-trivial (needs clang, kernel headers, BPF-capable runtime).

## Solution

Five deployment mechanisms were added to make KernelLens production-deployable.

### 1. Version Embedding via `ldflags`

Build-time variables are injected using Go's linker flags:

```go
// main.go
var (
    version = "dev"
    commit  = "unknown"
    date    = "unknown"
)
```

The Makefile injects real values at build time:
```makefile
LDFLAGS := -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)
go build -ldflags "$(LDFLAGS)" -o kernellens .
```

Result:
```
$ ./kernellens --version
kernellens e9ee61e-dirty (commit=e9ee61e, built=2026-08-15T19:46:42Z)
```

When built without the Makefile (`go build .`), the defaults (`dev`, `unknown`) are used — the binary still works, you just don't get version info.

### 2. Makefile

A proper build system with four targets:

```makefile
make generate   # compile eBPF C → Go bindings
make build      # build Go binary with version info
make all        # generate + build (default)
make install    # install to /usr/local/bin
make clean      # remove build artifacts
```

The key value: `make all` is a single command that takes you from source to a production-ready, version-stamped binary.

### 3. JSON Configuration File

Instead of passing 10 flags on every invocation, you can store defaults in a JSON file:

```json
{
  "format": "text",
  "metrics": ":9090",
  "sample_rate": 10,
  "stats_interval": "10s",
  "baseline": "30s",
  "alerts_only": false
}
```

```bash
sudo ./kernellens --config /etc/kernellens/config.json
```

**CLI flags always override config file values.** This is the standard precedence: defaults → config file → CLI flags. The implementation uses pointer fields (`*string`, `*uint`) to distinguish "not set" from "set to zero value":

```go
type Config struct {
    Format     *string `json:"format"`
    SampleRate *uint   `json:"sample_rate"`
    // ...
}
```

### 4. Systemd Unit File

`deploy/kernellens.service` turns KernelLens into a production daemon:

```ini
[Service]
Type=simple
ExecStart=/usr/local/bin/kernellens --config /etc/kernellens/config.json
Restart=on-failure
RestartSec=5s

# Security hardening
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
MemoryDenyWriteExecute=yes

KillSignal=SIGTERM
TimeoutStopSec=10s
```

Install:
```bash
sudo cp deploy/kernellens.service /etc/systemd/system/
sudo mkdir -p /etc/kernellens
sudo cp config.example.json /etc/kernellens/config.json
sudo systemctl daemon-reload
sudo systemctl enable --now kernellens

# View logs
journalctl -u kernellens -f
```

Key features:
- **Auto-restart** on failure (5s backoff)
- **Security hardening** — `NoNewPrivileges`, `ProtectSystem=strict`, `MemoryDenyWriteExecute`
- **Graceful shutdown** — sends SIGTERM (which we handle since Idea #5)
- **ConditionPathExists** — won't start if BTF isn't available (no BPF support)

### 5. Multi-Stage Dockerfile

`deploy/Dockerfile` builds KernelLens in a container:

```dockerfile
# Stage 1: Builder (has clang, Go, kernel headers)
FROM golang:1.22-bookworm AS builder
RUN apt-get install -y clang llvm libbpf-dev linux-headers-generic
COPY . .
RUN go generate ./... && go build -ldflags "..." -o /kernellens .

# Stage 2: Runtime (just the binary + headers for syscall resolution)
FROM debian:bookworm-slim
RUN apt-get install -y linux-libc-dev
COPY --from=builder /kernellens /usr/local/bin/kernellens
ENTRYPOINT ["kernellens"]
```

Build and run:
```bash
docker build -f deploy/Dockerfile -t kernellens .
docker run --rm --privileged kernellens --format json --sample-rate 10
```

**Why `--privileged`?** eBPF requires `CAP_BPF` + `CAP_PERFMON` + access to `/sys/kernel/btf/vmlinux`. For tighter security:
```bash
docker run --rm \
  --cap-add BPF --cap-add PERFMON --cap-add SYS_RESOURCE \
  -v /sys/kernel/btf:/sys/kernel/btf:ro \
  kernellens
```

## Files Changed

| File | Role |
|------|------|
| `main.go` | Added `--version` and `--config` flags, version variables, config loading |
| `config.go` | New: JSON config file parsing, CLI override logic |
| `config.example.json` | New: example config with all fields documented |
| `Makefile` | New: build system with generate/build/install/clean targets |
| `deploy/kernellens.service` | New: systemd unit with security hardening |
| `deploy/Dockerfile` | New: multi-stage Docker build |

## Usage

```bash
# Build with version info
make all

# Check version
./kernellens --version

# Use config file instead of CLI flags
sudo ./kernellens --config config.example.json

# CLI flags override config
sudo ./kernellens --config config.example.json --sample-rate 50

# Install as systemd service
sudo make install
sudo cp deploy/kernellens.service /etc/systemd/system/
sudo systemctl enable --now kernellens

# Docker
docker build -f deploy/Dockerfile -t kernellens .
docker run --rm --privileged kernellens
```

## Design Decisions

| Decision | Why |
|----------|-----|
| `ldflags` for version, not a version file | The version is baked into the binary at compile time. No runtime file to lose or mismatch. |
| JSON config, not YAML | JSON is in Go's stdlib (`encoding/json`). YAML would require a third-party dependency. We're maintaining the zero-external-deps philosophy. |
| Pointer fields in Config struct | `*string` vs `string` lets us distinguish "field not set in config" from "field set to empty string". Without this, config would override CLI flags set to zero/empty values. |
| Config file loaded early, then overridden | Precedence: defaults → config file → CLI flags. This is the standard pattern (systemd, Docker, Kubernetes all follow this). |
| `NoNewPrivileges=yes` in systemd | Even though KernelLens runs as root, this prevents it from gaining additional capabilities via setuid binaries. Defense in depth. |
| `ProtectSystem=strict` | Mounts the filesystem read-only except for explicitly allowed paths. If KernelLens is compromised, it can't modify system binaries. |
| Multi-stage Dockerfile | The builder stage is ~1.5 GB (clang, Go, headers). The runtime stage is ~80 MB (just debian-slim + libc-dev). Production images should be minimal. |
| `ConditionPathExists=/sys/kernel/btf/vmlinux` | systemd won't even try to start the service if BTF isn't available. This prevents confusing startup failures in containers or old kernels. |

## What You Learn

1. **`-ldflags -X` injects values at link time.** Go's linker can set any `string` variable in any package. The build system (Makefile, CI) provides the values, the code just declares the variables with defaults. This is how every Go project from Kubernetes to Terraform embeds version info.

2. **Config file precedence: defaults → file → flags.** This three-layer pattern is universal across production tools. The key insight is using pointer types (`*string`) to distinguish "not set" from "empty" — without this, you can't tell if a user explicitly passed `--format ""` or just didn't set the flag.

3. **systemd security hardening is easy and powerful.** Directives like `ProtectSystem=strict`, `NoNewPrivileges=yes`, and `MemoryDenyWriteExecute=yes` are one-liners that dramatically reduce blast radius. Most services don't use them because developers don't know they exist.

4. **Multi-stage Docker builds separate build deps from runtime.** The builder needs clang, Go, kernel headers (~1.5 GB). The runtime needs just the binary + libc-dev (~80 MB). Shipping the builder deps in production is a security risk (compilers enable malware compilation) and a waste of space.

5. **eBPF in containers requires explicit capabilities.** Docker's default seccomp profile blocks `bpf()` and `perf_event_open()`. You need either `--privileged` (too broad) or explicit `--cap-add BPF --cap-add PERFMON` (correct). Understanding Linux capabilities is essential for container security.

6. **Makefiles are not just for C.** Even in a Go project, a Makefile coordinates multi-step builds (generate → build), injects build metadata, and provides a consistent interface (`make all`) that abstracts away the underlying toolchain.
