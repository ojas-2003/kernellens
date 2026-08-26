# Production Readiness #9: Multi-Probe Expansion

## Problem

KernelLens has been listening to `raw_syscalls:sys_enter` — the "before" event. But knowing that a process called `read()` is only half the story. Production debugging requires:

1. **What did the syscall return?** Did `read()` return 4096 bytes or -1 (error)?
2. **How long did it take?** Did `futex()` block for 200ms or 200µs?
3. **Which syscalls are slow?** Alert on any syscall exceeding a threshold.

## Solution

A second BPF tracepoint handler hooks `raw_syscalls:sys_exit`, enabled with `--latency`. Combined with timestamp tracking, this gives full syscall lifecycle visibility.

### 1. sys_exit Tracepoint

A second BPF handler attached to `raw_syscalls:sys_exit`:

```c
SEC("tracepoint/raw_syscalls/sys_exit")
int handle_sys_exit(struct trace_event_raw_sys_exit *ctx)
{
    __s32 sc_id = (long)ctx->id;    // syscall number
    __s64 ret = ctx->ret;            // return value
    // ...
}
```

The `sys_exit` tracepoint fires after the syscall completes. It provides:
- `id` — the syscall number (same as on entry)
- `ret` — the return value (bytes read, file descriptor, or negative errno)

### 2. Latency Tracking via BPF Hash Map

A `BPF_MAP_TYPE_HASH` stores entry timestamps, keyed by `pid_tgid` (the full 64-bit thread identifier):

```c
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u64);       // pid_tgid
    __type(value, __u64);     // bpf_ktime_get_ns()
} entry_timestamps SEC(".maps");
```

**On sys_enter:** store `bpf_ktime_get_ns()` in the hash map.
**On sys_exit:** look up the entry timestamp, compute `duration = now - entry_ts`, delete the entry.

The key uses `bpf_get_current_pid_tgid()` — the full 64-bit value — so threads within the same process don't collide.

### 3. Expanded Event Struct

Three new fields were added:

```c
struct event {
    // ... existing fields ...
    __s64 ret_val;       // return value (exit only)
    __u64 duration_ns;   // syscall duration in nanoseconds (exit only)
    __u8  event_type;    // 0 = enter, 1 = exit
    __u8  _pad[7];       // alignment padding
};
```

### 4. Slow Syscall Alerting

`--slow <duration>` alerts when any syscall exceeds the threshold:

```
[ALERT] [EXIT] 11:14:16 pid=1673 syscall=futex (98) comm=containerd
  ret=0 latency=249.86ms  !! SLOW SYSCALL: futex took 249.86ms (threshold: 5ms)
```

### 5. Human-Readable Latency

Duration is auto-scaled to the right unit:

```go
func formatDuration(ns uint64) string {
    if ns < 1000        { return fmt.Sprintf("%dns", ns) }
    if ns < 1_000_000   { return fmt.Sprintf("%.1fµs", float64(ns)/1000) }
    if ns < 1_000_000_000 { return fmt.Sprintf("%.2fms", float64(ns)/1_000_000) }
    return fmt.Sprintf("%.2fs", float64(ns)/1_000_000_000)
}
```

## Files Changed

| File | Role |
|------|------|
| `trace.bpf.c` | Added sys_exit handler, entry_timestamps hash map, config_latency flag, expanded event struct |
| `formatter.go` | Added EventType/RetVal/DurationNs to Event, `[EXIT]` format, `formatDuration()` |
| `main.go` | Added `--latency` and `--slow` flags, sys_exit tracepoint attachment, slow alerting |

## Usage

```bash
# Enable latency tracking
sudo ./kernellens --latency

# See only slow syscalls (>10ms)
sudo ./kernellens --latency --slow 10ms --alerts-only

# JSON with latency data for log aggregation
sudo ./kernellens --latency --format json

# Combine with filters: watch nginx slow I/O
sudo ./kernellens --latency --slow 5ms --comm nginx --alerts-only
```

## Test Results

Real output from a test system (aarch64, kernel 7.0):

| Process | Syscall | Return Value | Latency |
|---------|---------|-------------|---------|
| containerd | futex | 0 | 249.86ms |
| containerd | futex | 0 | 30.02ms |
| rootlesskit | epoll_pwait | 0 | 2.01s |
| timeout | clock_nanosleep | 0 | 104.28ms |
| kernellens | write | 106 (bytes) | 9.3µs |
| kernellens | nanosleep | 0 | 128.0µs |

## Design Decisions

| Decision | Why |
|----------|-----|
| `--latency` flag (opt-in) | sys_exit doubles event volume. The hash map lookup + entry timestamp storage adds overhead. Default mode stays lightweight. |
| Hash map key = full pid_tgid | `bpf_get_current_pid_tgid()` returns 64 bits: upper 32 = process ID, lower 32 = thread ID. Using the full value prevents threads from overwriting each other's timestamps. |
| Delete entry on sys_exit | Without deletion, short-lived processes (execve → exit) would leak hash map entries. max_entries=10240 provides headroom for concurrent in-flight syscalls. |
| Emit on enter AND exit | The enter event has args and file paths. The exit event has return values and latency. They're complementary. Use `--alerts-only --slow 10ms` to see only exit events that matter. |
| event_type field, not separate struct | One event struct, one ring buffer, one reader, one decoder. Simpler code, simpler mental model. The event_type field distinguishes them. |
| Slow threshold uses Go duration | `--slow 10ms`, `--slow 100us`, `--slow 1s` — Go's `time.ParseDuration` handles the parsing. Natural, familiar syntax. |

## What You Learn

1. **Tracepoints come in pairs: enter and exit.** `raw_syscalls:sys_enter` fires before the kernel runs the syscall. `raw_syscalls:sys_exit` fires after. Together they give the full lifecycle: arguments → execution → return value + duration.

2. **Latency = exit_timestamp - enter_timestamp.** `bpf_ktime_get_ns()` returns monotonic nanosecond time. Storing it in a hash map on enter and reading it on exit gives sub-microsecond precision syscall timing — with zero user-space overhead.

3. **Hash maps are for per-entity state.** Unlike array maps (global config), hash maps store one entry per key. Here, each in-flight syscall gets its own entry keyed by thread ID. This is the same pattern used for connection tracking, request tracing, and session state in eBPF programs.

4. **Always delete hash map entries.** BPF hash maps don't auto-expire. If a process calls sys_enter but crashes before sys_exit, the entry persists forever. With max_entries=10240, this is bounded but still a leak. Production tools add cleanup logic or use LRU hash maps.

5. **Return values are rich data.** `read()` returning 4096 means "4KB read successfully." Returning -1 means error (check errno). `open()` returns a file descriptor number. `fork()` returns the child PID. Each syscall's return value has a different semantic — knowing this is fundamental to understanding what a process is doing.

6. **Slow syscall detection is the bridge to SRE.** "Which syscalls are blocking my process?" is the single most common performance debugging question. Traditional tools (strace) add ~40% overhead. eBPF-based latency tracking adds <1% overhead while running continuously in production.
