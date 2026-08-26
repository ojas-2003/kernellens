# Production Readiness #5: Anomaly Detection & Security Alerting

## Problem

Observing syscalls is useful. Knowing which ones are *abnormal* is where real security value lives. A production system needs to answer:
1. Is a process doing something it's never done before?
2. Is a process using a security-sensitive syscall (ptrace, memfd_create)?
3. What's the minimal set of syscalls a containerized app actually needs?

## Solution

Three detection mechanisms were implemented, plus automatic seccomp profile generation.

### 1. Suspicious Syscall Detection (Always Active)

20 syscalls are flagged as inherently security-sensitive, defined by **name** (architecture-independent) and resolved to IDs at startup:

```go
// baseline.go
var suspiciousSyscalls = map[string]string{
    "ptrace":          "process tracing/injection — used by debuggers and malware",
    "memfd_create":    "creates anonymous file in memory — fileless malware technique",
    "init_module":     "loads a kernel module — can rootkit the system",
    "bpf":             "loads BPF programs — powerful kernel instrumentation",
    "setns":           "enters a namespace — container escape vector",
    "userfaultfd":     "user-space page fault handling — used in container escapes",
    // ... 14 more
}
```

These always trigger `[ALERT]` regardless of whether a baseline was established.

### 2. Baseline Learning + Deviation Detection

With `--baseline <duration>`, the engine runs in two phases:

**Learning phase** — Records every `(process_name, syscall_id)` pair:
```
$ sudo ./kernellens --baseline 30s
anomaly: LEARNING mode for 30s — building baseline...
# ... 30 seconds of normal operation ...
anomaly: DETECTION mode — baseline has 66 unique (comm, syscall) pairs across 8 processes
```

**Detection phase** — Checks each event against the baseline:
- **NEW PROCESS**: a process name never seen during baseline → alert
- **NEW SYSCALL**: a known process using a syscall it never used before → alert

```
[ALERT] pid=64430  syscall=ptrace  (117) comm=strace  !! SUSPICIOUS: ptrace — process tracing/injection
[ALERT] pid=64490  syscall=exit_group (94) comm=sleep  !! NEW PROCESS: "sleep" was not seen during baseline
[ALERT] pid=1673   syscall=sched_yield (124) comm=containerd  !! NEW SYSCALL: not seen during baseline for "containerd"
```

### 3. Seccomp Profile Generation

With `--seccomp-out <file>`, KernelLens watches a process and auto-generates an OCI-compatible seccomp profile on exit. Example: watching `ls`:

```json
{
  "defaultAction": "SCMP_ACT_ERRNO",
  "architectures": ["SCMP_ARCH_AARCH64"],
  "syscalls": [{
    "names": ["brk","close","exit_group","faccessat","fcntl","fstat",
              "getdents64","getrandom","gettid","ioctl","mmap","mprotect",
              "munmap","newfstatat","openat","ppoll","prctl","prlimit64",
              "read","rseq","rt_sigaction","sched_getaffinity",
              "set_robust_list","set_tid_address","sigaltstack","statfs",
              "statx","write"],
    "action": "SCMP_ACT_ALLOW"
  }]
}
```

This profile allows exactly 28 syscalls — the minimum `ls` needs to function. Apply it with:
```bash
docker run --security-opt seccomp=ls-seccomp.json ...
```

### Implementation Details

**BaselineEngine** (`baseline.go`):
```go
type BaselineEngine struct {
    mu         sync.RWMutex
    learning   bool
    learnUntil time.Time
    profiles    map[string]map[int32]struct{}  // comm → set of syscall IDs
    suspicious  map[int32]string               // dangerous syscall IDs
    allSyscalls map[int32]struct{}             // every ID seen (for seccomp)
}
```

The `Process(event)` method returns an alert string (empty = no alert). The main event loop attaches it to `Event.Alert`:

```go
event.Alert = engine.Process(event)
if *alertsOnly && event.Alert == "" {
    continue  // suppress non-alert events
}
```

**SeccompProfile** (`seccomp.go`):
```go
type SeccompProfile struct {
    DefaultAction string          `json:"defaultAction"`
    Architectures []string        `json:"architectures,omitempty"`
    Syscalls      []SeccompFilter `json:"syscalls"`
}
```

Generated from `engine.ObservedSyscalls()`, resolved to names via the syscall table, sorted alphabetically for deterministic output.

**Signal handling** (`main.go`):
```go
signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
```

Both SIGINT (Ctrl-C) and SIGTERM (kill, timeout, systemd) trigger graceful shutdown, ensuring the seccomp profile is written.

## Files Changed

| File | Role |
|------|------|
| `baseline.go` | New: BaselineEngine, suspicious syscall list, learning/detection logic |
| `seccomp.go` | New: OCI seccomp profile generation + file writing |
| `formatter.go` | Added `Alert` field to Event, `[ALERT]` prefix in text formatter |
| `main.go` | Added `--baseline`, `--seccomp-out`, `--alerts-only` flags, SIGTERM handling |

## Usage

```bash
# Suspicious syscall alerts only (no baseline needed)
sudo ./kernellens --alerts-only

# Learn for 30s, then alert on deviations
sudo ./kernellens --baseline 30s --alerts-only

# Watch a container and generate its seccomp profile
sudo ./kernellens --comm myapp --seccomp-out myapp-seccomp.json
# Ctrl-C when done → profile written

# JSON alerts for log aggregation
sudo ./kernellens --baseline 1m --alerts-only --format json
```

## Design Decisions

| Decision | Why |
|----------|-----|
| Suspicious list uses names, not numbers | Architecture-independent. Resolved to IDs at startup via the same syscall table. |
| Two-phase baseline (learn → detect) | Learning on real traffic captures actual behavior. Static allowlists miss runtime dependencies. |
| Alerts as a field on Event, not separate type | Same formatter pipeline handles both normal events and alerts. JSON output naturally includes the alert field. |
| `--alerts-only` flag | In detection mode, you might see 100k events/sec but only care about the 3 alerts. |
| Seccomp written on exit (not streaming) | The profile should represent the FULL observed set. Writing mid-run would produce incomplete profiles. |
| Handle SIGTERM + SIGINT | `timeout`, `systemd stop`, and `kill` all send SIGTERM. Without handling it, cleanup (seccomp write) is skipped. |
| Default-deny seccomp | `SCMP_ACT_ERRNO` rejects unlisted syscalls. This is the principle of least privilege — only allow what was observed. |

## What You Learn

1. **Behavioral baselines beat static rules.** A static rule "alert on ptrace" catches known threats. A baseline that learns "nginx normally uses these 40 syscalls" catches unknown threats — any syscall not in the baseline is suspicious, even if it's not on a known-bad list.

2. **Seccomp profiles should be generated, not hand-written.** Manually listing the ~30 syscalls that `ls` needs is error-prone and architecture-dependent. Observing real behavior and generating the profile automatically is more accurate and maintainable.

3. **The OCI seccomp format is simple JSON.** It's just `defaultAction` + a list of `(names, action)` pairs. Docker and Kubernetes consume it directly. Understanding this format lets you build security tooling that integrates with the container ecosystem.

4. **Signal handling is a production requirement.** SIGINT (Ctrl-C), SIGTERM (systemd/Kubernetes), and SIGHUP (terminal disconnect) must all trigger graceful shutdown. Missing SIGTERM means your tool loses data when orchestrators stop it.

5. **Anomaly detection = set difference.** The core algorithm is trivially simple: baseline is a set of `(comm, syscall_id)` pairs. Detection is checking if the current pair is in the set. The engineering complexity is in collecting the baseline correctly, handling edge cases (new processes, baseline expiry), and presenting alerts clearly.

6. **Least-privilege is measurable.** The generated seccomp profile for `ls` allows exactly 28 syscalls out of ~330 available. That's a 91.5% reduction in attack surface — and it's automatically derived, not manually configured.
