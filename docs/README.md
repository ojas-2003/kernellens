# KernelLens — Production Readiness Documentation

KernelLens is an eBPF-based syscall observability tool that monitors system call activity in real-time with near-zero overhead. It evolved from a simple 79-line tracer (`syscallsnoop`) into a production-grade tool through a series of deliberate engineering improvements.

## Project Architecture

```
                    ┌──────────────────────────────────────────────┐
                    │                  KERNEL                      │
                    │                                              │
  Any process       │   raw_syscalls:sys_enter tracepoint          │
  calls a syscall ──┼──►  handle_sys_enter() [trace.bpf.c]        │
                    │       │                                      │
                    │       ├── kernel_event_counter++ (per-CPU)   │
                    │       ├── PID filter map ──► skip?           │
                    │       ├── Syscall allowlist ──► skip?        │
                    │       ├── Sample rate check ──► skip?        │
                    │       │                                      │
                    │       ▼                                      │
                    │     Ring Buffer (1 MB)                       │
                    │       └── on full: drop_counter++ (per-CPU)  │
                    └───────┬──────────────────────────────────────┘
                            │
                    ┌───────▼──────────────────────────────────────┐
                    │              USER-SPACE [main.go]             │
                    │                                              │
                    │  ringbuf.Reader ──► binary.Decode            │
                    │       │                                      │
                    │       ├── comm filter (user-side)            │
                    │       ├── syscall name lookup [syscalls.go]  │
                    │       ├── anomaly detection [baseline.go]    │
                    │       │                                      │
                    │       ▼                                      │
                    │  Formatter (text / json) ──► stdout          │
                    │  PerfMonitor ──► [PERF] logs (stderr)        │
                    │  Metrics counters ──► /metrics (Prometheus)  │
                    └──────────────────────────────────────────────┘
```

## File Map

| File | Lines | Purpose |
|------|-------|---------|
| `trace.bpf.c` | 179 | eBPF kernel program — tracepoint hook, filter maps, perf maps, ring buffer |
| `main.go` | 205 | Entry point — CLI flags, eBPF lifecycle, event loop, perf monitor |
| `formatter.go` | 57 | `Formatter` interface, `TextFormatter`, `JSONFormatter` |
| `filter.go` | 89 | Filter config parsing, BPF map population, comm matching |
| `metrics.go` | 106 | Prometheus `/metrics` endpoint, `/healthz`, kernel + user counters |
| `syscalls.go` | 116 | Runtime syscall name resolution from system kernel headers |
| `perfmon.go` | 131 | Health monitor — per-CPU map reading, events/sec, drop tracking |
| `config.go` | 80 | JSON config file parsing, CLI override logic |
| `Makefile` | 40 | Build system — generate, build, install, clean |
| `deploy/kernellens.service` | 55 | systemd unit with security hardening |
| `dashboard.go` | 230 | Live terminal dashboard — ANSI TUI, event aggregation |
| `deploy/Dockerfile` | 45 | Multi-stage Docker build for eBPF |
| `deploy/grafana-dashboard.json` | 180 | Pre-built Grafana dashboard (8 panels) |

## Production Readiness Measures

Each document below covers one production readiness improvement — what it does, how it works at the code level, design decisions made, and what engineering concepts it teaches.

| # | Document | Status | Summary |
|---|----------|--------|---------|
| 1 | [Structured Output & Export Backends](01-structured-output.md) | Done | Multi-format output, Prometheus metrics, stdout/stderr separation |
| 2 | [Filtering & Targeting](02-filtering-and-targeting.md) | Done | Kernel-side PID/syscall filtering, user-side comm filtering |
| 3 | [Syscall Name Resolution](03-syscall-name-resolution.md) | Done | Dynamic architecture-aware name lookup from system headers |
| 4 | [Syscall Argument Capture](04-syscall-argument-capture.md) | Done | File path capture via BPF map config, verifier fix, raw args |
| 5 | [Anomaly Detection & Security Alerting](05-anomaly-detection.md) | Done | Baseline learning, suspicious syscall alerts, seccomp profile generation |
| 6 | [Performance & Reliability Hardening](06-performance-reliability.md) | Done | Per-CPU drop/event counters, event sampling, health monitor, Prometheus metrics |
| 7 | [Deployment & Packaging](07-deployment-packaging.md) | Done | Version embedding, Makefile, config files, systemd service, Dockerfile |
| 8 | [Dashboard & Visualization](08-dashboard-visualization.md) | Done | Live terminal TUI, Grafana dashboard JSON |
| 9 | [Multi-Probe Expansion](09-multi-probe-expansion.md) | Done | sys_exit tracepoint, return values, latency tracking, slow syscall alerts |
| 10 | Sandbox Harness Integration | Planned | Auto-generate seccomp profiles, audit layer |

## Quick Start

```bash
# Build (requires Linux with kernel headers, Go, clang)
make all                                              # or: go generate ./... && go build

# Run
sudo ./kernellens                                     # all syscalls, text format
sudo ./kernellens --format json | jq '.syscall_name'  # JSON, pipe to jq
sudo ./kernellens --pid 1234 --syscall 56,221         # filtered
sudo ./kernellens --metrics :9090                     # with Prometheus endpoint
sudo ./kernellens --config config.example.json        # from config file

# Version
./kernellens --version

# Install as system service
sudo make install
sudo cp deploy/kernellens.service /etc/systemd/system/
sudo systemctl enable --now kernellens
```

## Requirements

- Linux kernel 5.8+ with BTF support
- Go 1.21+
- Clang (for eBPF compilation via `go generate`)
- Root or `CAP_BPF` + `CAP_PERFMON` capabilities
- Kernel headers installed (`linux-headers` or equivalent package)
