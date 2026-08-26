# KernelLens

**eBPF-based syscall observability for production Linux systems.**

KernelLens monitors system call activity in real-time with near-zero overhead (<1% CPU). It hooks into the kernel's `raw_syscalls` tracepoints using eBPF, giving you full visibility into what every process is doing — without modifying applications or restarting services.

## Install

```bash
# Homebrew (Linux)
brew tap ojas-2003/kernellens
brew install kernellens

# Or: one-liner
curl -sSL https://raw.githubusercontent.com/ojas-2003/kernellens/main/scripts/install.sh | sudo bash

# Or: from source
git clone https://github.com/ojas-2003/kernellens.git
cd kernellens && make all && sudo make install
```

## Usage

```bash
sudo kernellens                                          # all syscalls, text output
sudo kernellens --format json | jq '.syscall_name'       # JSON, pipe to jq
sudo kernellens --pid 1234 --syscall 56,221              # filter by PID / syscall
sudo kernellens --comm nginx                             # filter by process name
sudo kernellens --latency --slow 10ms --alerts-only      # slow syscall detection
sudo kernellens --dashboard                              # live terminal TUI
sudo kernellens --metrics :9090                          # Prometheus endpoint
sudo kernellens --baseline 30s                           # anomaly detection
sudo kernellens --config config.example.json             # load from config file
```

## Features

- **Kernel-side filtering** — PID, syscall ID, and sampling filters run in eBPF (zero user-space overhead for filtered events)
- **Syscall latency tracking** — sub-microsecond precision via `sys_enter`/`sys_exit` tracepoint pair
- **Slow syscall alerts** — `--slow 10ms` flags any syscall exceeding the threshold
- **Anomaly detection** — learns a baseline, alerts on unusual syscalls
- **Live dashboard** — real-time terminal TUI with top syscalls, processes, and alerts
- **Prometheus metrics** — `/metrics` endpoint for Grafana dashboards
- **Seccomp profile generation** — auto-generate OCI seccomp profiles from observed syscalls
- **Structured output** — text or JSON, stdout/stderr separation
- **Per-CPU drop tracking** — kernel-side counters for ring buffer overflow visibility
- **Systemd-ready** — ships with a hardened service unit

## Requirements

- Linux kernel 5.8+ with BTF support
- Root or `CAP_BPF` + `CAP_PERFMON` capabilities

## Documentation

See the [docs/](docs/) directory for detailed write-ups on each feature.

## License

MIT
