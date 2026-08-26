# Production Readiness #2: Filtering & Targeting

## Problem

Without filtering, KernelLens captures **every syscall from every process** on the entire system. A typical Linux server generates 50,000–200,000+ syscalls per second. That means:
- The ring buffer fills and drops events constantly
- CPU is wasted decoding and formatting events you don't care about
- Output is an unreadable firehose — finding what you need is like drinking from a fire hydrant

In production, you almost always want to watch a **specific process**, a **specific set of syscalls**, or both.

## Solution

Filtering is implemented at **two levels** — kernel-side and user-side — for maximum performance.

### Kernel-Side Filtering (trace.bpf.c)

Three new BPF maps were added to the eBPF program:

```c
// trace.bpf.c

// 1. PID filter — single target PID (0 = capture all)
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} config_pid SEC(".maps");

// 2. Syscall allowlist — hash map of allowed syscall IDs
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 512);
    __type(key, __s32);
    __type(value, __u8);
} filter_syscalls SEC(".maps");

// 3. Syscall filter active flag (0 = allow all, 1 = allowlist mode)
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8);
} filter_syscalls_active SEC(".maps");
```

The eBPF handler checks these maps **before** touching the ring buffer:

```c
int handle_sys_enter(struct trace_event_raw_sys_enter *ctx)
{
    __u32 key = 0;
    __u32 pid = bpf_get_current_pid_tgid() >> 32;

    // PID filter — bail before any ring buffer allocation
    __u32 *target_pid = bpf_map_lookup_elem(&config_pid, &key);
    if (target_pid && *target_pid != 0 && pid != *target_pid)
        return 0;

    // Syscall filter — only if activated
    __u8 *active = bpf_map_lookup_elem(&filter_syscalls_active, &key);
    if (active && *active) {
        __s32 sc_id = ctx->id;
        if (!bpf_map_lookup_elem(&filter_syscalls, &sc_id))
            return 0;
    }

    // ... passed all filters → reserve ring buffer and emit event
}
```

**Why this matters:** A filtered-out event costs ~50 nanoseconds (two map lookups + return). An unfiltered event costs ~500+ nanoseconds (ring buffer reserve, memcpy, submit, user-space read, decode, format). That's a **10x difference per event**, and on a busy server with 100k syscalls/sec, it's the difference between 0.5% CPU and 5% CPU.

### User-Space Filtering (filter.go)

The `--comm` filter runs in user-space because eBPF has no `strcmp()` function:

```go
// filter.go

func MatchesCommFilter(comm, filter string) bool {
    if filter == "" {
        return true
    }
    return comm == filter
}
```

This is checked in the event loop in `main.go` after decoding, before formatting.

### Map Population (filter.go)

User-space populates the BPF maps after loading objects but **before** attaching the tracepoint:

```go
// filter.go

func ApplyKernelFilters(objs *bpfObjects, cfg FilterConfig) error {
    // PID filter
    if cfg.PID != 0 {
        key := uint32(0)
        objs.ConfigPid.Put(key, cfg.PID)
    }

    // Syscall allowlist
    if len(cfg.Syscalls) > 0 {
        // Activate the filter flag first
        objs.FilterSyscallsActive.Put(uint32(0), uint8(1))
        // Then populate the allowlist
        for _, sc := range cfg.Syscalls {
            objs.FilterSyscalls.Put(sc, uint8(1))
        }
    }
    return nil
}
```

### Startup Ordering (main.go)

The order of operations matters critically:

```
1. loadBpfObjects()        — load eBPF program + maps into kernel
2. ApplyKernelFilters()    — populate filter maps with user's criteria
3. link.Tracepoint()       — THEN attach to the tracepoint

Never: attach first, filter second (events leak through the gap)
```

## Data Flow With Filters

```
                     syscall fires
                         │
                         ▼
              ┌── PID matches? ──┐
              │                  │
           NO │               YES│
              ▼                  ▼
           return 0     ┌── syscall in ──┐
          (zero cost)   │  allowlist?    │
                        │               │
                     NO │            YES│
                        ▼               ▼
                     return 0      reserve ring buffer
                    (zero cost)    fill event, submit
                                        │
                                        ▼
                              user-space reads event
                                        │
                                        ▼
                              ┌── comm matches? ──┐
                              │                   │
                           NO │                YES│
                              ▼                   ▼
                           discard            format + print
```

## Usage

```bash
# Watch only PID 1234
sudo ./kernellens --pid 1234

# Watch only execve and openat (syscall numbers are arch-specific!)
sudo ./kernellens --syscall 221,56

# Watch only nginx processes
sudo ./kernellens --comm nginx

# Combine everything: nginx's file opens as JSON
sudo ./kernellens --comm nginx --syscall 56 --format json

# Find syscall numbers on your arch:
grep '__NR_openat' /usr/include/aarch64-linux-gnu/asm/unistd_64.h
```

## Design Decisions

| Decision | Why |
|----------|-----|
| Filter in kernel, not user-space | Rejected events never cross the kernel/user boundary. On busy systems this is the difference between usable and unusable. |
| `BPF_MAP_TYPE_ARRAY` for PID | O(1), fixed-size, zero overhead. Perfect for a single config value. |
| `BPF_MAP_TYPE_HASH` for syscall allowlist | O(1) lookup, dynamic size. Ideal for a set of allowed values. |
| Separate "active" flag for syscall filter | An empty hash returns NULL for all lookups, indistinguishable from "filter everything". The flag distinguishes "no filter" from "empty filter". |
| Comm filter stays user-side | eBPF has no `strcmp()`. Byte-by-byte loops in BPF inflate verifier complexity and are fragile. The marginal cost of one string compare in Go is negligible. |
| Filters applied before tracepoint attach | Prevents a startup race where unfiltered events leak through before configuration is complete. |

## What You Learn

1. **Kernel-side filtering is the #1 eBPF performance technique.** Every serious eBPF tool (Falco, Cilium, bpftrace) filters in-kernel. If you let everything cross to user-space and filter there, you've thrown away eBPF's primary advantage.

2. **BPF maps are bidirectional communication channels.** They're not just for sending data out of the kernel — user-space writes configuration INTO maps that the kernel program reads. This is the standard pattern for configuring eBPF programs at runtime.

3. **The "active flag" pattern is essential.** In any system where an empty collection means "match nothing" but you want it to mean "no filter", you need a separate boolean. This appears in eBPF, database query builders, ACL systems, and firewall rules.

4. **Startup ordering prevents race conditions.** In production, the gap between "start capturing" and "configuration applied" causes data quality issues. Always configure first, then activate — never the reverse.

5. **Know when NOT to use eBPF.** String comparison is awkward in eBPF. Rather than writing fragile, verifier-heavy code, we do it in user-space with a simple `==`. Choosing the right boundary between kernel and user-space code is a key eBPF design skill.

6. **Map type selection is a data structure decision.** `ARRAY` = fixed-size contiguous memory (O(1), no hashing). `HASH` = dynamic entries with key lookup (O(1) amortized, handles any key type). `RINGBUF` = FIFO streaming from kernel to user. Picking the wrong one either wastes memory or kills performance.
