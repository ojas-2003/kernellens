<div align="center">

# KernelLens

### See what your kernel sees.

**Real-time syscall observability powered by eBPF — with near-zero overhead.**

[![Release](https://img.shields.io/github/v/release/ojas-2003/kernellens?style=flat-square&color=00d4aa&label=latest)](https://github.com/ojas-2003/kernellens/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.22+-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev)
[![eBPF](https://img.shields.io/badge/eBPF-powered-f5a623?style=flat-square&logo=linux&logoColor=white)](https://ebpf.io)
[![Homebrew](https://img.shields.io/badge/brew_install-kernellens-FBB040?style=flat-square&logo=homebrew&logoColor=white)](https://github.com/ojas-2003/homebrew-kernellens)

---

KernelLens hooks into Linux's `raw_syscalls` tracepoints to give you full visibility into what every process is doing — **without modifying applications, without restarting services, and at <1% CPU overhead.**

Built with eBPF (C) + Go. One binary. No dependencies. Production-ready.

</div>

---

## Why KernelLens?

| | **strace** | **perf trace** | **KernelLens** |
|---|:---:|:---:|:---:|
| Overhead | ~40% | ~5-10% | **<1%** |
| Needs to attach to PID | Yes | Yes | **No** |
| System-wide monitoring | Limited | Yes | **Yes** |
| Kernel-side filtering | No | Partial | **Yes** |
| Latency tracking | No | Yes | **Yes** |
| Anomaly detection | No | No | **Yes** |
| Prometheus metrics | No | No | **Yes** |
| Live dashboard | No | No | **Yes** |
| Seccomp profile gen | No | No | **Yes** |
| Run in production | No | Risky | **Designed for it** |

---

## Quick Start

```bash
# Install (pick one)
brew tap ojas-2003/kernellens && brew install kernellens     # Homebrew
curl -sSL https://raw.githubusercontent.com/ojas-2003/kernellens/main/scripts/install.sh | sudo bash  # Script
git clone https://github.com/ojas-2003/kernellens && cd kernellens && make all && sudo make install    # Source

# Run
sudo kernellens
```

---

## What Can It Do?

### Watch everything in real-time
```bash
$ sudo kernellens
11:14:16 pid=1892  syscall=read     (0)   comm=nginx         args=[12, 0x7fff5c8a0, 4096]
11:14:16 pid=1892  syscall=write    (1)   comm=nginx         args=[14, 0x55ab3e200, 612]
11:14:16 pid=2041  syscall=futex    (98)  comm=postgres      args=[0x7f2a1c000, 128, 0]
11:14:17 pid=1337  syscall=openat   (257) comm=node          args=[-100, 0x55d4f8c00, 0]  path=/etc/ssl/certs
```

### Find slow syscalls instantly
```bash
$ sudo kernellens --latency --slow 5ms --alerts-only

[ALERT] [EXIT] 11:14:16 pid=1673  syscall=futex (98)  comm=containerd
  ret=0 latency=249.86ms  !! SLOW SYSCALL: futex took 249.86ms (threshold: 5ms)

[ALERT] [EXIT] 11:14:18 pid=892   syscall=read  (0)   comm=postgres
  ret=8192 latency=12.34ms  !! SLOW SYSCALL: read took 12.34ms (threshold: 5ms)
```

### Detect anomalies automatically
```bash
$ sudo kernellens --baseline 30s --alerts-only

# Learns normal behavior for 30 seconds, then alerts on anything unusual:
[ALERT] 11:15:02 pid=4521  syscall=ptrace (101) comm=suspicious
  !! ANOMALY: ptrace not seen during baseline — possible debugging/injection attempt
```

### Live terminal dashboard
```bash
$ sudo kernellens --dashboard
```
```
╔══════════════════════════════════════════════════════════════════╗
║  KernelLens v1.1.1              uptime: 2m 34s                 ║
║  filters: comm=nginx            kernel: 6.1.0                 ║
╠══════════════════════════════════════════════════════════════════╣
║  PERF  events/s: 1,247  drops/s: 0  drop_rate: 0.00%          ║
╠══════════════════════════════════════════════════════════════════╣
║  TOP SYSCALLS              TOP PROCESSES                       ║
║  read       ████████ 312   nginx      ██████████ 891           ║
║  write      ██████   248   postgres   ████       342           ║
║  futex      █████    201   node       ██         114           ║
║  epoll_wait ████     156                                       ║
╠══════════════════════════════════════════════════════════════════╣
║  RECENT ALERTS                                                 ║
║  11:14:16 SLOW SYSCALL: futex took 249.86ms (threshold: 5ms)  ║
╚══════════════════════════════════════════════════════════════════╝
```

### Export to Prometheus + Grafana
```bash
$ sudo kernellens --metrics :9090
# Prometheus scrapes http://localhost:9090/metrics
# Pre-built Grafana dashboard included (deploy/grafana-dashboard.json)
```

### Generate seccomp profiles from real traffic
```bash
$ sudo kernellens --comm myapp --baseline 2m --seccomp-out myapp-seccomp.json
# Watches myapp for 2 minutes, then writes an OCI seccomp profile
# containing only the syscalls it actually used. Ship it to production.
```

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                         LINUX KERNEL                                │
│                                                                     │
│   Any process ──► raw_syscalls:sys_enter ──► handle_sys_enter()     │
│                   raw_syscalls:sys_exit  ──► handle_sys_exit()      │
│                         │                                           │
│                         ├── PID filter map ──► skip?                │
│                         ├── Syscall allowlist ──► skip?             │
│                         ├── Sample rate ──► skip?                   │
│                         ├── Latency tracking (hash map)             │
│                         │                                           │
│                         ▼                                           │
│                    Ring Buffer (1 MB)                                │
│                         └── on full: drop_counter++ (per-CPU)       │
└─────────┬───────────────────────────────────────────────────────────┘
          │
┌─────────▼───────────────────────────────────────────────────────────┐
│                        USER SPACE (Go)                              │
│                                                                     │
│   ringbuf.Reader ──► Decode ──► Filter ──► Anomaly Detection        │
│                                    │                                │
│                    ┌───────────────┼───────────────┐                │
│                    ▼               ▼               ▼                │
│              Text/JSON        Dashboard      Prometheus             │
│              (stdout)          (TUI)        (/metrics)              │
└─────────────────────────────────────────────────────────────────────┘
```

---

## All Flags

```
Usage: sudo kernellens [flags]

Output:
  --format text|json       Output format (default: text)
  --alerts-only            Only print events that trigger alerts

Filtering:
  --pid <id>               Filter by process ID
  --syscall <ids>          Comma-separated syscall IDs (e.g., 0,1,59)
  --comm <name>            Filter by process name (e.g., nginx)
  --sample-rate <N>        Emit every Nth event

Performance:
  --latency                Enable sys_exit tracking for return values + timing
  --slow <duration>        Alert on syscalls slower than this (e.g., 10ms)
  --stats-interval <dur>   Log performance stats periodically

Security:
  --baseline <duration>    Learn normal behavior, then alert on anomalies
  --seccomp-out <file>     Write OCI seccomp profile on exit

Monitoring:
  --metrics <addr>         Start Prometheus endpoint (e.g., :9090)
  --dashboard              Live terminal TUI

Config:
  --config <file>          Load settings from JSON config file
  --version                Print version and exit
```

---

## How It Works

KernelLens is split into two halves:

| Layer | Language | File | What it does |
|-------|----------|------|-------------|
| **Kernel** | C (eBPF) | `trace.bpf.c` | Hooks `raw_syscalls:sys_enter` and `sys_exit`. Runs inside the kernel at wire speed. Filters, samples, and tracks latency — all before data ever reaches user space. |
| **User** | Go | `main.go` + 12 modules | Loads the eBPF program, reads the ring buffer, resolves syscall names, detects anomalies, formats output, serves Prometheus metrics, renders the dashboard. |

The eBPF program is compiled to bytecode and **embedded in the Go binary** — one file, no dependencies, no kernel module compilation needed at runtime.

---

## Production Readiness

This isn't a toy. KernelLens was built through 9 deliberate production-hardening iterations:

| # | Feature | What it solves |
|---|---------|---------------|
| 1 | [Structured Output](docs/01-structured-output.md) | Machine-parseable JSON, Prometheus metrics, stdout/stderr separation |
| 2 | [Filtering](docs/02-filtering-and-targeting.md) | Kernel-side PID/syscall filtering — zero overhead for excluded events |
| 3 | [Syscall Resolution](docs/03-syscall-name-resolution.md) | Dynamic name lookup from system headers — works on any architecture |
| 4 | [Argument Capture](docs/04-syscall-argument-capture.md) | File paths, FDs, flags — see what syscalls are operating on |
| 5 | [Anomaly Detection](docs/05-anomaly-detection.md) | Baseline learning + alerting on never-seen-before syscalls |
| 6 | [Performance Hardening](docs/06-performance-reliability.md) | Per-CPU drop counters, event sampling, health monitoring |
| 7 | [Deployment](docs/07-deployment-packaging.md) | Makefile, systemd service, Docker, config files, version embedding |
| 8 | [Dashboard](docs/08-dashboard-visualization.md) | Live terminal TUI + pre-built Grafana dashboard |
| 9 | [Multi-Probe](docs/09-multi-probe-expansion.md) | sys_exit tracepoint, return values, sub-microsecond latency tracking |

---

## Requirements

- Linux kernel **5.8+** with BTF support
- Root or `CAP_BPF` + `CAP_PERFMON` capabilities
- That's it. Single binary. No runtime dependencies.

---

## Tech Stack

`eBPF` `C` `Go` `cilium/ebpf` `Ring Buffers` `Per-CPU Maps` `Tracepoints` `Prometheus` `Grafana` `systemd` `Docker`

---

<div align="center">

**Built by [Ojas Gupta](https://github.com/ojas-2003)**

If this helped you understand eBPF or Linux internals, drop a star.

</div>
