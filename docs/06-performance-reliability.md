# Production Readiness #6: Performance & Reliability Hardening

## Problem

KernelLens works — but does it work *reliably*? On a busy server doing hundreds of thousands of syscalls per second, three critical questions were unanswered:

1. **Are we losing events?** The ring buffer has finite capacity. When it's full, `bpf_ringbuf_reserve` returns NULL and the event is gone forever. Before this change, that happened silently.
2. **How much load is the kernel actually seeing?** User-space only sees events that survive filtering and ring buffer admission. The real syscall pressure could be 10x higher.
3. **Can we throttle gracefully?** On an overloaded system, we need a way to reduce output without losing visibility entirely.

## Solution

Four mechanisms were implemented to make KernelLens production-reliable.

### 1. Kernel-Side Drop Counter (Per-CPU)

A `BPF_MAP_TYPE_PERCPU_ARRAY` tracks how many times the ring buffer rejected an event:

```c
// trace.bpf.c
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} drop_counter SEC(".maps");

// In the handler:
struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
if (!e) {
    __u64 *drop_cnt = bpf_map_lookup_elem(&drop_counter, &zero);
    if (drop_cnt)
        (*drop_cnt)++;   // per-CPU — no atomics needed
    return 0;
}
```

**Why per-CPU?** On a 4-core system doing 100k syscalls/sec per core, a shared counter would need 400k atomic increments/sec — cache-line bouncing across all cores. Per-CPU counters give each core its own memory slot. Zero contention, zero cache-line bouncing. User-space sums the per-CPU values when it reads.

### 2. Kernel-Side Event Counter (Per-CPU)

A second per-CPU counter tracks every syscall the kernel sees — *before any filtering*:

```c
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} kernel_event_counter SEC(".maps");

// At the very top of the handler, before any filter:
__u64 *total_cnt = bpf_map_lookup_elem(&kernel_event_counter, &zero);
if (total_cnt)
    (*total_cnt)++;
```

This answers "how many syscalls is the system actually doing?" — independent of our filters or ring buffer capacity.

### 3. Event Sampling

`--sample-rate N` tells the kernel to emit only every Nth event (after filters pass but before ring buffer allocation):

```c
// Kernel side: per-CPU counter for modulo check
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} sample_counter SEC(".maps");

// Config: written by user-space
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} config_sample_rate SEC(".maps");

// In the handler (after PID/syscall filters):
__u32 *rate = bpf_map_lookup_elem(&config_sample_rate, &zero);
if (rate && *rate > 1) {
    __u64 *s_cnt = bpf_map_lookup_elem(&sample_counter, &zero);
    if (s_cnt) {
        (*s_cnt)++;
        if (*s_cnt % *rate != 0)
            return 0;
    }
}
```

The sample counter is per-CPU for the same reason as the drop counter: avoiding cross-core contention on the hot path.

### 4. Health Monitor Goroutine

`PerfMonitor` periodically reads the kernel counters and logs a summary:

```go
// perfmon.go
type PerfMonitor struct {
    objs     *bpfObjects
    interval time.Duration
    stop     chan struct{}
    totalKernelEvents atomic.Uint64
    totalDrops        atomic.Uint64
}
```

Every `--stats-interval`, it reads the per-CPU maps, sums across CPUs, and logs:
```
[PERF] events/sec=474227  drops/sec=126689  drop_rate=26.71%  total_kernel=2371135  total_drops=633443
```

On shutdown, a final summary is always printed:
```
[PERF] final: kernel_events=6179328  dropped=1797353  drop_rate=29.09%  user_events=4376279
```

All values are also exposed as Prometheus metrics.

## Files Changed

| File | Role |
|------|------|
| `trace.bpf.c` | Added 4 new BPF maps (drop_counter, kernel_event_counter, config_sample_rate, sample_counter), drop tracking on reserve failure, sampling logic |
| `perfmon.go` | New: PerfMonitor goroutine, per-CPU map reading, health logging |
| `metrics.go` | Added `kernellens_kernel_events_total` and `kernellens_dropped_total` Prometheus counters |
| `main.go` | Added `--sample-rate` and `--stats-interval` flags, PerfMonitor lifecycle, final summary |

## Usage

```bash
# See performance stats every 10 seconds
sudo ./kernellens --stats-interval 10s

# Sample 1-in-100 events (reduces ring buffer pressure on busy systems)
sudo ./kernellens --sample-rate 100

# Full production setup: sampling + stats + metrics
sudo ./kernellens --sample-rate 10 --stats-interval 10s --metrics :9090

# Check drop rate via Prometheus
curl http://localhost:9090/metrics | grep dropped
```

## Test Results

On a test system (aarch64, kernel 7.0):

| Mode | Events/sec | Drops/sec | Drop Rate |
|------|-----------|-----------|-----------|
| No sampling | ~474,000 | ~127,000 | 26.7% |
| `--sample-rate 10` | ~1,000 | 0 | 0.0% |

Sampling reduced the drop rate from 27% to zero while maintaining statistical visibility.

## Design Decisions

| Decision | Why |
|----------|-----|
| Per-CPU maps for all hot-path counters | Eliminates cache-line bouncing. On a 4-core system, 4 cores incrementing the same memory address causes ~40x slowdown due to MESI protocol cache invalidation. Per-CPU maps give each core its own slot. |
| Sampling happens AFTER filters | If you filter for PID 1234 and sample 1-in-10, you get 1-in-10 of PID 1234's events. If sampling happened before filters, you'd randomly miss events from your target. |
| Drop counter at ring buffer reserve | This is the exact point of data loss. Counting elsewhere (e.g., user-space timeout) would be an estimate, not a measurement. |
| Stats on stderr, not stdout | Follows Unix convention from Idea #1. Stats logs go to stderr so they don't contaminate the event data stream on stdout. |
| Final summary always prints | Even without `--stats-interval`, the shutdown path reads the counters once. You always know if you lost events. |
| readPerCPUSum uses cilium/ebpf Lookup | The library handles the per-CPU value slice internally — one value per possible CPU. We just sum them. |

## What You Learn

1. **Per-CPU maps eliminate hot-path contention.** A `BPF_MAP_TYPE_PERCPU_ARRAY` gives each CPU its own copy of the value. Writes are local to the CPU cache line — no atomic operations, no cross-core invalidation. User-space reads all copies and sums. This is the standard pattern for eBPF counters in production (used by Cilium, Falco, and every serious eBPF tool).

2. **You MUST track ring buffer drops.** `bpf_ringbuf_reserve` returns NULL when the buffer is full. Without counting this, you have a silent data gap — you think you're seeing everything but you're missing 30% of events. This is the #1 reliability bug in eBPF tools.

3. **Sampling is a kernel-side throttle.** Doing `counter % N != 0 → return` in the kernel means N-1 out of N events never allocate ring buffer memory, never cross the kernel/user boundary. It's statistically representative and reduces CPU + memory pressure by a factor of N.

4. **The MESI protocol makes shared counters expensive.** When multiple CPUs increment the same memory address, the cache line containing that address bounces between CPU caches (MESI protocol: Modified, Exclusive, Shared, Invalid). Each increment requires the line to move from Shared → Exclusive → Modified on the writing core, and invalidation on all others. Per-CPU counters avoid this entirely.

5. **Observability about your observability tool.** The most meta but most important lesson: your monitoring tool itself needs monitoring. "How many events did the kernel see?" and "How many did we lose?" are the first questions an oncall asks when investigating a gap in the data.

6. **Sampling goes after filtering, not before.** This is a subtle but critical ordering decision. If you sample before filtering, you randomly discard events that might have been the ones matching your filter. By sampling after filters, you guarantee that every filtered event has an equal chance of being emitted.
