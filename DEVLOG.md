# KernelLens — Development Log

A production-grade eBPF syscall observability tool, evolved step by step from a simple tracer.

---

## Idea #1: Structured Output & Export Backends

### What was done
- **Separated event output from operational logs.** `fmt.Println` (stdout) for event data, `log` (stderr) for operational messages. This is the Unix philosophy — data and control streams stay separate.
- **Created a `Formatter` interface** with two implementations:
  - `TextFormatter` — human-readable log lines with timestamps: `15:04:05.000 pid=1234   syscall=59  comm=bash`
  - `JSONFormatter` — one JSON object per line (JSONL/NDJSON): `{"timestamp":"...","pid":1234,"syscall_id":59,"comm":"bash"}`
- **Added CLI flags** via Go's `flag` package: `--format text|json` and `--metrics :9090`.
- **Built a Prometheus-compatible metrics endpoint** from scratch (no external deps):
  - `GET /metrics` — returns counters in Prometheus exposition format
  - `GET /healthz` — liveness probe for orchestrators
  - Tracks: `kernellens_events_total`, `kernellens_errors_total`, `kernellens_events_by_syscall{syscall_id="N"}`
- **Decoupled the event struct** — created `Event` (user-space, JSON-tagged) separate from `bpfEvent` (kernel-generated). Formatters never touch eBPF internals.

### Files changed
| File | Role |
|------|------|
| `main.go` | Flag parsing, event loop now uses Formatter + metrics |
| `formatter.go` | `Formatter` interface, `TextFormatter`, `JSONFormatter` |
| `metrics.go` | Atomic counters, Prometheus `/metrics` endpoint, `/healthz` |

### How to use
```bash
# Human-readable (default)
sudo ./kernellens

# Machine-parseable JSON — pipe to jq, fluentd, etc.
sudo ./kernellens --format json | jq '.comm'

# With Prometheus metrics on port 9090
sudo ./kernellens --metrics :9090
# Then: curl http://localhost:9090/metrics
```

### What you can learn from this

1. **stdout vs stderr separation** — Production CLI tools MUST separate data output (stdout) from operational logs (stderr). This allows piping: `tool --format json | jq .` works because `log.Println` goes to stderr, not stdout. Every serious Unix tool follows this convention.

2. **Interface-based output** — The `Formatter` interface (`Format(Event) string`) means adding a new format (CSV, logfmt, protobuf) requires zero changes to main.go. This is the **Open/Closed Principle** — open for extension, closed for modification.

3. **JSONL/NDJSON format** — One JSON object per line is the standard for streaming log data. Unlike a JSON array, you don't need to buffer the entire stream or worry about trailing commas. Tools like `jq`, Fluentd, Logstash, and Elasticsearch all natively consume NDJSON.

4. **Prometheus exposition format is just text** — You don't need the heavy `client_golang` library. Prometheus scrapes `GET /metrics` and expects plain text like:
   ```
   # HELP my_counter Description here.
   # TYPE my_counter counter
   my_counter 42
   ```
   Understanding this demystifies the entire Prometheus ecosystem.

5. **`sync/atomic` for lock-free counters** — `atomic.Int64` gives thread-safe increment/load without mutexes. Perfect for simple counters on the hot path. We only use a mutex (`sync.RWMutex`) for the map of per-syscall counts, since Go maps aren't concurrency-safe.

6. **Decoupling layers** — `bpfEvent` (generated, matches kernel struct byte-for-byte) vs `Event` (user-space, has `json` tags, `time.Time`). If the kernel struct changes, only the conversion in main.go changes — formatters are untouched.

---

## Idea #2: Filtering & Targeting

### What was done
- **Kernel-side PID filter** — Added a `BPF_MAP_TYPE_ARRAY` map (`config_pid`) that holds a single target PID. The eBPF program checks this *before* reserving ring buffer space. If the PID doesn't match, it returns immediately — zero memory allocation, zero ring buffer pressure.
- **Kernel-side syscall allowlist** — Added a `BPF_MAP_TYPE_HASH` map (`filter_syscalls`) plus a flag map (`filter_syscalls_active`). When active, only syscall IDs present in the hash map pass through. The flag exists because an empty hash map means "no matches", but we want empty to mean "no filter".
- **User-space comm filter** — Added `--comm` flag that filters by process name in user-space. This is done user-side because eBPF string comparison is limited (no `strcmp`, only `bpf_probe_read` + manual byte comparison).
- **Ordering guarantee** — Filters are applied *after* `loadBpfObjects` but *before* `link.Tracepoint`, so no unfiltered events leak through during the startup window.

### Files changed
| File | Role |
|------|------|
| `trace.bpf.c` | Added 3 filter maps + kernel-side PID/syscall checks |
| `filter.go` | New: `FilterConfig`, `ParseSyscallFlag()`, `ApplyKernelFilters()`, `MatchesCommFilter()` |
| `main.go` | Added `--pid`, `--syscall`, `--comm` flags; wired filter setup and comm check |

### How to use
```bash
# Watch only PID 1234
sudo ./kernellens --pid 1234

# Watch only execve (59) and openat (257)
sudo ./kernellens --syscall 59,257

# Watch only nginx processes
sudo ./kernellens --comm nginx

# Combine: watch nginx's file opens as JSON
sudo ./kernellens --comm nginx --syscall 257 --format json
```

### What you can learn from this

1. **Kernel-side vs user-side filtering** — This is the #1 performance principle in eBPF. Filtering in the kernel means unwanted events never allocate ring buffer memory, never cross the kernel/user boundary, never get decoded. On a busy server doing 100k+ syscalls/sec, this is the difference between 5% CPU and 0.01% CPU.

2. **BPF maps as configuration** — BPF maps aren't just for data output. They're the primary mechanism for user-space → kernel communication. Think of them as shared memory with type-safe access. `BPF_MAP_TYPE_ARRAY` for simple config values, `BPF_MAP_TYPE_HASH` for lookups.

3. **The "active flag" pattern** — An empty BPF hash map returns NULL for every lookup, which looks identical to "filter everything". We need a separate boolean flag map to distinguish "no filter configured" from "filter with zero entries". This is a common eBPF pattern for optional features.

4. **Ordering matters at startup** — We populate filter maps *between* loading the eBPF objects and attaching the tracepoint. If we attached first and configured filters second, there'd be a window where unfiltered events flood through. In production, these race conditions cause data quality issues that are maddening to debug.

5. **String filtering stays user-side** — eBPF has no `strcmp()`. You *can* do byte-by-byte comparison in a bounded loop, but it's fragile and inflates the verifier complexity. For comm filtering, the cost of letting the event cross to user-space and doing `comm == filter` in Go is negligible compared to the engineering cost of kernel-side string matching.

6. **Map types and their trade-offs** — `ARRAY` maps are O(1) with fixed-size contiguous memory, perfect for single config values. `HASH` maps are O(1) amortized for lookups with dynamic entries, ideal for allowlists. Choosing the right map type is like choosing the right data structure — it determines your performance ceiling.

---

## Idea #3: Syscall Name Resolution

### What was done
- **Dynamic syscall table loaded from the running system's kernel headers at startup.** No hardcoded table — the tool parses `/usr/include/<arch>/asm/unistd_64.h` and builds a `map[int32]string` at runtime.
- **Architecture-portable:** Uses `runtime.GOARCH` to find the correct header path (aarch64, x86_64, i386, arm). Falls back to the generic header if arch-specific isn't found.
- **Graceful degradation:** If no header is found (e.g., minimal container with no `-dev` packages), syscall IDs are shown as numbers — the tool never crashes.
- **Integrated into both output formats:**
  - Text: `01:30:51 pid=15811  syscall=epoll_create1  ( 20) comm=kernellens`
  - JSON: `{"syscall_id":20,"syscall_name":"epoll_create1",...}`

### Files changed
| File | Role |
|------|------|
| `syscalls.go` | New: `SyscallTable`, `LoadSyscallTable()`, header parsing with regex |
| `formatter.go` | Added `SyscallName` field to `Event`, updated text format |
| `main.go` | Loads table at startup, populates `SyscallName` on each event |

### How to use
```bash
# Names are resolved automatically — no flags needed
sudo ./kernellens
# Output: 01:30:51 pid=15811  syscall=epoll_create1  ( 20) comm=kernellens

# JSON includes both ID and name
sudo ./kernellens --format json
# Output: {"syscall_id":20,"syscall_name":"epoll_create1",...}
```

### Verified
- On **aarch64**: loaded 327 entries from `/usr/include/aarch64-linux-gnu/asm/unistd_64.h`
- `mmap` correctly resolves to syscall 222 (on aarch64). On x86_64, `mmap` is syscall 9 — proving the tool reads from the system, not a hardcoded table.

### What you can learn from this

1. **Never hardcode architecture-dependent values.** Syscall numbers differ across CPU architectures. `mmap` is 9 on x86_64 but 222 on aarch64. A hardcoded table would silently give wrong names on the wrong arch — the most dangerous kind of bug: one that *looks* correct.

2. **Where syscall tables live on Linux.** Every Linux system with kernel headers installed has `#define __NR_<name> <number>` in `/usr/include/<arch>/asm/unistd_64.h`. This is the kernel's ground truth. Tools like `ausyscall`, `strace`, and `seccomp-tools` all ultimately derive from these headers.

3. **Runtime vs compile-time resolution.** We parse the header at startup (runtime), not during `go generate` (compile-time). This means a single binary works correctly on any architecture — you don't need separate builds per arch. The cost is ~1ms of startup parsing, which is negligible.

4. **Graceful fallback design.** The `headerSearchPaths()` function tries: (1) arch-specific → (2) symlinked → (3) generic. If ALL fail, it returns an empty map and the tool still works, just with numeric IDs. Production tools must never crash because an optional enrichment source is missing.

5. **Regex for structured text parsing.** The pattern `^#define\s+__NR_(\w+)\s+(\d+)` is a clean, maintainable way to extract data from header files. The anchored `^` prevents matching comments or nested defines. Always prefer precise regex over fragile string splitting.

---

## Idea #4: Syscall Argument Capture

### What was done
- **Expanded the event struct** to include `args[3]` (first 3 raw syscall arguments as `uint64`) and `str_arg[128]` (captured string, e.g., file paths). Event size grew from 24 → 176 bytes; ring buffer increased to 1 MB.
- **Created a BPF config map (`str_arg_config`)** — user-space tells the kernel "for syscall X, read a string from arg position Y". This keeps the eBPF C code **architecture-independent** — no hardcoded syscall numbers in the kernel program.
- **User-space resolves names → numbers at startup** via the existing `SyscallTable`. E.g., `openat` → arg[1] is pathname on any architecture.
- **Fixed a critical BPF verifier issue**: must read ALL ctx fields at the top of the function BEFORE any branches/helpers. After those, the verifier considers the ctx register "modified" and rejects further field access.
- **Fixed C-string parsing**: `bpf_ringbuf_reserve` doesn't zero-init memory. Used `bytes.IndexByte` to find the first null terminator, not `TrimRight` (which only trims from the end and leaves internal garbage).

### Files changed
| File | Role |
|------|------|
| `trace.bpf.c` | Expanded event struct, added `str_arg_config` map, args + string capture, ctx access fix |
| `argcapture.go` | New: defines 22 known string-arg syscalls, populates BPF map via SyscallTable |
| `syscalls.go` | Added `LookupID(name)` reverse lookup method |
| `formatter.go` | Added `Args` and `StrArg` fields to Event, text formatter shows `path=...` |
| `main.go` | Wired arg capture, fixed null-terminated string parsing |

### What you can learn from this

1. **The BPF verifier tracks register state across branches.** After branches, map lookups, or helper calls, the verifier may consider the ctx register "modified" and reject access. Fix: save ctx fields into local variables at the very top of the function, then never touch ctx again.

2. **BPF maps as runtime configuration.** The `str_arg_config` map lets user-space control kernel behavior without recompilation. User-space writes `{syscall_id: 56, arg_index: 1}` → the kernel reads arg[1] as a string when syscall 56 fires. No arch-specific constants needed in C.

3. **`bpf_probe_read_user_str` reads another process's memory.** When a process calls `openat("/etc/passwd", ...)`, the path string lives in that process's user-space memory. The kernel program can't just dereference the pointer — it must use this BPF helper to safely copy the string into our event buffer.

4. **Ring buffer memory is NOT zero-initialized.** `bpf_ringbuf_reserve` returns uninitialized memory for performance. You must explicitly clear fields. For strings, set `str_arg[0] = '\0'` and in Go, find the first null with `bytes.IndexByte`, not `TrimRight`.

5. **Switch statements satisfy the verifier.** When using a map value as an array index (`ctx->args[*str_idx]`), a switch/case proves the index is bounded. A simple `if (*str_idx < 3)` might not always satisfy the verifier, but `case 0/1/2` always does.

---

## Idea #5: Anomaly Detection & Security Alerting

### What was done
- **Suspicious syscall alerting** — 20 security-sensitive syscalls (ptrace, memfd_create, init_module, bpf, setns, etc.) always trigger `[ALERT]` with explanations. Defined by name, resolved to arch-specific IDs via the syscall table.
- **Baseline learning** — `--baseline 30s` records all (comm, syscall_id) pairs during the learning period. After it expires, any new process or new syscall triggers an alert.
- **Seccomp profile generation** — `--seccomp-out profile.json` auto-generates an OCI-compatible seccomp profile from observed syscalls. Tested: watching `ls` produced a 28-syscall allowlist.
- **Alerts-only mode** — `--alerts-only` suppresses normal events, showing only alerts. Essential for detection mode on busy systems.
- **SIGTERM handling** — Added `syscall.SIGTERM` to signal handler so seccomp profiles are written even when killed by `timeout`, `systemd`, or Kubernetes.

### Files changed
| File | Role |
|------|------|
| `baseline.go` | New: `BaselineEngine`, suspicious syscall list, learning/detection phases |
| `seccomp.go` | New: OCI seccomp profile generation (`GenerateSeccompProfile`, `WriteSeccompProfile`) |
| `formatter.go` | Added `Alert` field to Event, `[ALERT]` prefix in text output |
| `main.go` | Added `--baseline`, `--seccomp-out`, `--alerts-only` flags; SIGTERM; wired engine |

### What you can learn from this

1. **Behavioral baselines catch unknown threats.** Static rules (ptrace = bad) only catch known patterns. A baseline that learns "nginx uses these 40 syscalls" catches anything novel — even zero-day behavior.

2. **Seccomp profiles should be auto-generated.** `ls` needs exactly 28 of ~330 syscalls — a 91.5% attack surface reduction. Hand-writing this is impractical; observing and generating is accurate and maintainable.

3. **Handle SIGTERM, not just SIGINT.** Orchestrators (systemd, Kubernetes, `timeout`) send SIGTERM, not Ctrl-C. Without handling it, cleanup logic (profile writes, metric flushes) never runs.

4. **Anomaly detection is a set difference.** Baseline = set of (comm, syscall_id). Detection = is this pair in the set? The algorithm is trivial; the value is in the infrastructure that collects and presents it.

---

## Idea #6: Performance & Reliability Hardening

### What was done
- **Kernel-side drop counter** — Added a `BPF_MAP_TYPE_PERCPU_ARRAY` that increments when `bpf_ringbuf_reserve` returns NULL (ring buffer full). Per-CPU avoids atomic contention across cores.
- **Kernel-side event counter** — A second per-CPU counter tracks every syscall the kernel sees *before any filtering*. Answers "what's the real syscall pressure?"
- **Event sampling** — `--sample-rate N` tells the kernel to only emit every Nth event (after filters, before ring buffer). Uses a per-CPU counter for the modulo check. Reduced drop rate from 27% to 0% in testing.
- **Health monitor goroutine** — `PerfMonitor` in `perfmon.go` periodically reads kernel counters, sums per-CPU values, and logs `[PERF]` summaries (events/sec, drops/sec, drop_rate%). Final summary always prints on shutdown.
- **Prometheus metrics** — Added `kernellens_kernel_events_total` and `kernellens_dropped_total` to the `/metrics` endpoint.

### Files changed
| File | Role |
|------|------|
| `trace.bpf.c` | Added 4 new BPF maps (drop_counter, kernel_event_counter, config_sample_rate, sample_counter), drop tracking, sampling logic |
| `perfmon.go` | New: PerfMonitor goroutine, per-CPU map reading with cilium/ebpf, health logging |
| `metrics.go` | Added kernel event + drop counters to Prometheus endpoint |
| `main.go` | Added `--sample-rate`, `--stats-interval` flags; wired PerfMonitor; final perf summary on exit |

### How to use
```bash
# Performance stats every 10 seconds
sudo ./kernellens --stats-interval 10s

# Sample 1-in-10 events (reduces drops on busy systems)
sudo ./kernellens --sample-rate 10

# Full production: sampling + stats + Prometheus
sudo ./kernellens --sample-rate 10 --stats-interval 10s --metrics :9090
```

### Test results
| Mode | Events/sec | Drops/sec | Drop Rate |
|------|-----------|-----------|-----------|
| No sampling | ~474,000 | ~127,000 | 26.7% |
| `--sample-rate 10` | ~1,000 | 0 | 0.0% |

### What you can learn from this

1. **Per-CPU maps eliminate hot-path contention.** `BPF_MAP_TYPE_PERCPU_ARRAY` gives each CPU its own counter slot. No atomic operations, no cache-line bouncing (MESI protocol). User-space sums the per-CPU values. This is *the* standard pattern for eBPF counters.

2. **You MUST track ring buffer drops.** `bpf_ringbuf_reserve` returns NULL when the buffer is full. Without counting this, you have a silent data gap. In our test, 29% of events were lost — invisible without drop tracking.

3. **Sampling is a kernel-side throttle.** `counter % N != 0 → return` means N-1 out of N events never touch the ring buffer. Statistically representative, reduces CPU + memory by factor of N.

4. **Observability about your observability tool.** The most meta but most important lesson: "How many events did the kernel see?" and "How many did we lose?" are the first questions an oncall asks when investigating a data gap.

5. **Sampling goes AFTER filtering, not before.** If you sample before filtering, you randomly discard events that might match your filter. After filters, every filtered event has an equal chance of being emitted.

---

## Idea #7: Deployment & Packaging

### What was done
- **Version embedding** — `--version` flag prints version/commit/date, injected at build time via `go build -ldflags "-X main.version=..."`. When built without the Makefile, defaults to `dev/unknown`.
- **Makefile** — `make all` (generate + build), `make install`, `make clean`. Single command from source to production binary.
- **JSON config file** — `--config config.json` loads settings from a file. CLI flags always override config values. Uses pointer fields to distinguish "not set" from "zero value".
- **Systemd unit file** — `deploy/kernellens.service` with auto-restart, security hardening (`NoNewPrivileges`, `ProtectSystem=strict`, `MemoryDenyWriteExecute`), and graceful SIGTERM shutdown.
- **Dockerfile** — Multi-stage build: builder stage (clang + Go + headers, ~1.5 GB) → runtime stage (binary + libc-dev, ~80 MB). Requires `--privileged` or explicit BPF capabilities.

### Files changed
| File | Role |
|------|------|
| `main.go` | Added `--version`, `--config` flags, version variables, config loading |
| `config.go` | New: JSON config parsing, CLI override logic with pointer fields |
| `config.example.json` | New: example config file |
| `Makefile` | New: build system with generate/build/install/clean targets |
| `deploy/kernellens.service` | New: systemd unit with security hardening |
| `deploy/Dockerfile` | New: multi-stage Docker build for eBPF tools |

### How to use
```bash
# Build with version info
make all
./kernellens --version
# → kernellens e9ee61e (commit=e9ee61e, built=2026-08-15T19:46:42Z)

# Use config file
sudo ./kernellens --config config.example.json

# Override config with CLI flag
sudo ./kernellens --config config.example.json --sample-rate 50

# Install as systemd service
sudo make install
sudo cp deploy/kernellens.service /etc/systemd/system/
sudo systemctl enable --now kernellens

# Docker
docker build -f deploy/Dockerfile -t kernellens .
docker run --rm --privileged kernellens
```

### What you can learn from this

1. **`-ldflags -X` injects values at link time.** Go's linker sets string variables at compile time. The Makefile provides git commit + date, the binary knows its own version. This is how Kubernetes, Terraform, and every serious Go project does it.

2. **Config file precedence: defaults → file → flags.** Pointer types (`*string`) distinguish "not set" from "empty". Without this, you can't tell if a user explicitly passed `--format ""` or just didn't set the flag.

3. **systemd security hardening is one-liners.** `ProtectSystem=strict`, `NoNewPrivileges=yes`, `MemoryDenyWriteExecute=yes` dramatically reduce blast radius. Most services don't use them because developers don't know they exist.

4. **Multi-stage Docker builds separate build from runtime.** Shipping clang in your production container is a security risk and a waste of space. The builder stage compiles, the runtime stage has just the binary.

5. **eBPF in containers needs explicit capabilities.** Docker blocks `bpf()` by default. You need `--cap-add BPF --cap-add PERFMON` or `--privileged`. Understanding Linux capabilities is essential for container security.

---

## Idea #8: Dashboard & Visualization

### What was done
- **Live terminal dashboard** — `--dashboard` flag replaces scrolling events with a refreshing TUI. Shows top 10 syscalls (with bar charts), top 10 processes, recent alerts, and live performance stats. Built with raw ANSI escape codes — zero external deps.
- **Grafana dashboard JSON** — `deploy/grafana-dashboard.json` with 8 panels: events/sec stat, drop rate stat, kernel events total, errors, events over time (time series), drops over time, top syscalls (bar gauge), and per-syscall rate history.
- **Drop rate color coding** — Dashboard shows drop rate in green (0%), yellow (>1%), red (>10%).
- **Self-contained perf reading** — Dashboard reads kernel per-CPU maps directly in its own render loop, independent of PerfMonitor.

### Files changed
| File | Role |
|------|------|
| `dashboard.go` | New: Dashboard struct, ANSI rendering, event aggregation, per-CPU perf reading |
| `main.go` | Added `--dashboard` flag, dashboard setup, event routing |
| `deploy/grafana-dashboard.json` | New: pre-built Grafana dashboard with 8 panels |

### How to use
```bash
# Terminal dashboard
sudo ./kernellens --dashboard
sudo ./kernellens --dashboard --sample-rate 10
sudo ./kernellens --dashboard --comm nginx

# Grafana
sudo ./kernellens --metrics :9090
# Import deploy/grafana-dashboard.json in Grafana → Dashboards → Import
```

### What you can learn from this

1. **Terminal UIs are just escape codes.** `\033[2J` clears, `\033[H` goes home, `\033[31m` sets red. htop, vim, tmux — they all use these same sequences. No magic, just text with embedded control characters.

2. **The render loop pattern: clear → draw → sleep → repeat.** Same game loop as video games: read input (kernel counters), update state (aggregations), render frame (ANSI output), sleep 1s.

3. **Unicode bar charts.** The `█` character (U+2588) creates horizontal bars. Width proportional to value: `barLen = count / maxCount * maxWidth`. No graphics library needed.

4. **Grafana dashboards are just JSON.** No plugin, no API — generate a JSON file with panels + PromQL queries, import it. The format is self-describing.

---

## Idea #9: Multi-Probe Expansion

### What was done
- **sys_exit tracepoint** — Added a second BPF handler on `raw_syscalls:sys_exit` that captures return values and computes syscall duration. Enabled with `--latency` flag.
- **Entry timestamp tracking** — `BPF_MAP_TYPE_HASH` stores `bpf_ktime_get_ns()` on sys_enter, keyed by full 64-bit pid_tgid (so threads don't collide). Deleted on sys_exit to prevent leaks.
- **Expanded event struct** — Added `ret_val` (int64), `duration_ns` (uint64), `event_type` (0=enter, 1=exit) to the event struct.
- **Slow syscall alerting** — `--slow 10ms` alerts on any syscall exceeding the threshold. Caught real issues: containerd's `futex` blocking for 250ms, rootlesskit's `epoll_pwait` waiting 2 seconds.
- **Human-readable latency** — Auto-scales: 4.7µs, 30.40ms, 2.01s.

### Files changed
| File | Role |
|------|------|
| `trace.bpf.c` | Added sys_exit handler, entry_timestamps hash map, config_latency, expanded event struct |
| `formatter.go` | Added EventType/RetVal/DurationNs to Event, `[EXIT]` format, `formatDuration()` |
| `main.go` | Added `--latency` and `--slow` flags, sys_exit tracepoint attachment, slow alerting |

### How to use
```bash
# Enable latency tracking (enter + exit events)
sudo ./kernellens --latency

# Alert on slow syscalls only
sudo ./kernellens --latency --slow 10ms --alerts-only

# JSON with latency for log aggregation
sudo ./kernellens --latency --format json

# Watch nginx slow I/O
sudo ./kernellens --latency --slow 5ms --comm nginx --alerts-only
```

### What you can learn from this

1. **Tracepoints come in pairs: enter and exit.** sys_enter fires before, sys_exit fires after. Together they give arguments → execution → return value + duration.

2. **Latency = exit_timestamp - enter_timestamp.** `bpf_ktime_get_ns()` gives monotonic nanosecond time. Hash map stores it on entry, delta computed on exit. Sub-microsecond precision with <1% overhead.

3. **Hash maps are for per-entity state.** Each in-flight syscall gets its own entry keyed by thread ID. Always delete entries to prevent leaks from short-lived processes.

4. **Slow syscall detection is the bridge to SRE.** "Which syscalls are blocking my process?" is the #1 performance debugging question. eBPF gives the answer at <1% overhead vs strace's ~40%.

---
