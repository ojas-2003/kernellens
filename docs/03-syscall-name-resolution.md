# Production Readiness #3: Syscall Name Resolution

## Problem

The tool was printing raw syscall numbers:

```
pid=15383  syscall=20  comm=kernellens
pid=15383  syscall=222 comm=kernellens
```

Nobody memorizes that `20` is `epoll_create1` or `222` is `mmap`. Worse, these numbers are **architecture-dependent** — `mmap` is 222 on aarch64 but 9 on x86_64. A hardcoded lookup table built for one architecture would silently give **wrong names** on another, which is worse than no names at all.

## Solution

KernelLens dynamically parses the running system's kernel headers at startup to build a syscall number-to-name map. Zero hardcoding — the mapping is always correct for the machine it runs on.

### Where Syscall Numbers Come From

There are two separate sources of truth involved:

**1. The raw syscall number (from the kernel directly):**

```c
// trace.bpf.c line 85
e->syscall_id = ctx->id;
```

`ctx` is a `struct trace_event_raw_sys_enter *` — a kernel-provided struct that the `raw_syscalls:sys_enter` tracepoint fills automatically. The `.id` field is the value from the CPU register (`x8` on aarch64, `rax` on x86_64) — the actual syscall number the process requested. This comes straight from the kernel, no interpretation.

**2. The human-readable name (from system headers):**

Every Linux system with kernel headers installed has files like:

```
/usr/include/aarch64-linux-gnu/asm/unistd_64.h    (aarch64)
/usr/include/x86_64-linux-gnu/asm/unistd_64.h     (x86_64)
/usr/include/asm-generic/unistd.h                  (generic fallback)
```

These contain lines like:
```c
#define __NR_io_setup 0
#define __NR_openat 56
#define __NR_execve 221
#define __NR_mmap 222
```

These are the same headers the kernel was compiled from — they define the ABI contract between user-space and the kernel.

### How the Resolution Works (syscalls.go)

**Step 1 — Find the right header for this architecture:**

```go
// syscalls.go

var archTriplet = map[string]string{
    "arm64": "aarch64-linux-gnu",
    "amd64": "x86_64-linux-gnu",
    "386":   "i386-linux-gnu",
    "arm":   "arm-linux-gnueabihf",
}

func headerSearchPaths() []string {
    paths := []string{}
    if triplet, ok := archTriplet[runtime.GOARCH]; ok {
        paths = append(paths,
            fmt.Sprintf("/usr/include/%s/asm/unistd_64.h", triplet),
            // ...
        )
    }
    // fallbacks...
    paths = append(paths, "/usr/include/asm-generic/unistd.h")
    return paths
}
```

`runtime.GOARCH` returns the architecture of the running binary (`arm64`, `amd64`, etc.). This maps to the Linux header directory triplet (`aarch64-linux-gnu`, `x86_64-linux-gnu`).

**Step 2 — Parse `#define __NR_<name> <number>` lines:**

```go
var nrRegex = regexp.MustCompile(`^#define\s+__NR_(\w+)\s+(\d+)`)

func parseHeader(path string) (SyscallTable, error) {
    f, err := os.Open(path)
    // ...
    table := make(SyscallTable)  // map[int32]string
    scanner := bufio.NewScanner(f)
    for scanner.Scan() {
        matches := nrRegex.FindStringSubmatch(scanner.Text())
        if matches == nil {
            continue
        }
        name := matches[1]    // e.g., "mmap"
        num := matches[2]     // e.g., "222"
        table[int32(num)] = name
    }
    return table, nil
}
```

**Step 3 — Use it in the event loop (main.go):**

```go
// Loaded once at startup
syscallTable := LoadSyscallTable()

// Used for every event
event := Event{
    SyscallName: syscallTable.Resolve(e.SyscallId),
    // ...
}
```

### Proof It's Architecture-Correct

Tested on the aarch64 Lima VM:

```
$ sudo ./kernellens
2026/08/05 01:30:51 syscall table: loaded 327 entries from
    /usr/include/aarch64-linux-gnu/asm/unistd_64.h (arch=arm64)

01:30:51.613 pid=15811  syscall=mmap               (222) comm=kernellens
```

Verification:
```bash
$ grep '__NR_mmap' /usr/include/aarch64-linux-gnu/asm/unistd_64.h
#define __NR_mmap 222

# On x86_64, mmap is syscall 9 — completely different number.
# A hardcoded x86 table would say "222 = mbind" — silently wrong.
```

## Data Flow

```
CPU register x8 (aarch64) / rax (x86_64)
    │
    │  contains the raw syscall number
    ▼
kernel fills ctx->id in the tracepoint struct
    │
    ▼
trace.bpf.c:  e->syscall_id = ctx->id    ← number from kernel
    │
    ▼
ring buffer → user-space → binary.Decode
    │
    ▼
syscallTable.Resolve(id) → name           ← name from system headers
    │
    ▼
Event{SyscallID: 222, SyscallName: "mmap"}
```

## Fallback Behavior

The system degrades gracefully through three levels:

```
1. /usr/include/<arch>/asm/unistd_64.h    ← best: arch-specific
2. /usr/include/asm/unistd_64.h           ← good: symlinked on some distros
3. /usr/include/asm-generic/unistd.h      ← ok: generic, works for most arches
4. (none found)                           ← shows "unknown(222)" — never crashes
```

This matters in production because minimal containers (Alpine, scratch-based) often don't have kernel headers installed. The tool keeps working; you just see numbers instead of names.

## Usage

```bash
# Names appear automatically — no flags needed
sudo ./kernellens
# 01:30:51 pid=15811  syscall=epoll_create1  ( 20) comm=kernellens
# 01:30:51 pid=15811  syscall=mmap           (222) comm=kernellens

# JSON includes both the raw ID and the resolved name
sudo ./kernellens --format json
# {"syscall_id":222,"syscall_name":"mmap","pid":15811,...}

# Look up syscall numbers on your specific arch
grep '#define __NR_' /usr/include/aarch64-linux-gnu/asm/unistd_64.h | head -20
```

## Design Decisions

| Decision | Why |
|----------|-----|
| Parse at runtime, not compile-time | A single binary works on any architecture. No cross-compilation matrix needed. Cost: ~1ms at startup. |
| Read from system headers, not hardcode | Syscall numbers differ between aarch64/x86_64/arm/i386. Hardcoding is guaranteed to be wrong on at least one platform. |
| Use `runtime.GOARCH` for header path | Go's built-in arch detection maps cleanly to Linux's header directory naming convention. |
| Regex parsing (`^#define\s+__NR_...`) | The header format has been stable for 20+ years. Regex is cleaner than a C parser and handles all known variants. |
| Graceful fallback to numeric IDs | Production tools must never crash because an enrichment source is missing. Numbers are ugly but correct. |
| Both ID and name in JSON output | Downstream tools may want to aggregate by numeric ID (stable across kernel versions) while displaying the name for humans. |

## What You Learn

1. **Syscall numbers are an architecture ABI, not a universal constant.** The x86_64, aarch64, and arm syscall tables evolved independently. Tools that hardcode x86 numbers will silently mislabel syscalls on ARM servers — a class of bug that's invisible until someone reads the output carefully.

2. **Kernel headers are the source of truth.** The files in `/usr/include/asm/` are generated from the kernel source and define the exact ABI contract. Tools like `strace`, `ausyscall`, and `seccomp-tools` all derive their tables from these headers.

3. **Runtime resolution beats compile-time embedding for portability.** Parsing a small file at startup costs almost nothing (~1ms for 327 entries) and means you ship one binary, not one per architecture.

4. **Graceful degradation is a production requirement.** If the headers aren't installed, the tool should work with reduced functionality (numeric IDs), not crash. The `LoadSyscallTable()` function tries multiple paths and always returns a valid (possibly empty) map.

5. **Keep both representations.** The JSON output includes `syscall_id` (numeric, stable, machine-friendly) AND `syscall_name` (human-friendly, may vary by arch). Downstream consumers can choose which to use. Never discard information when enriching.
