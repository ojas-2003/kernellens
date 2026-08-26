# Production Readiness #4: Syscall Argument Capture

## Problem

Knowing *which* syscall was called isn't enough. You need to know *what was passed*:
- `openat` was called — but what file?
- `execve` was called — but what binary?
- `connect` was called — but to what address?

Without arguments, a syscall trace is like a phone log that shows "call made" but not who was called.

## Solution

### The Architecture Challenge

Syscall arguments live in CPU registers, accessible via `ctx->args[N]` in the eBPF tracepoint. But knowing *which* arg is a file path requires knowing the syscall's signature — and syscall numbers are architecture-dependent.

Hardcoding `if (ctx->id == 257) /* openat on x86_64 */` would break on aarch64 where openat is 56.

### The Design: BPF Map as Runtime Config

Instead of hardcoding anything in the eBPF C code, we use a BPF hash map that user-space populates at startup:

```
User-space (Go):                        Kernel (eBPF):
                                         
syscallTable.LookupID("openat") → 56     str_arg_config map:
                                          key=56  → value=1  (read arg[1] as string)
syscallTable.LookupID("execve") → 221    key=221 → value=0  (read arg[0] as string)
```

The eBPF program just checks the map — no arch-specific logic:

```c
__u8 *str_idx = bpf_map_lookup_elem(&str_arg_config, &sc_id);
if (str_idx) {
    // read string from ctx->args[*str_idx]
}
```

### The Verifier Fix

The first attempt failed with: `dereference of modified ctx ptr R6 off=16 disallowed`

The BPF verifier tracks the ctx register across all code paths. After branches, map lookups, and helper calls, it may consider the register "modified" and reject further access. The fix:

```c
// trace.bpf.c — read ALL ctx fields FIRST, before any branches

int handle_sys_enter(struct trace_event_raw_sys_enter *ctx)
{
    // Save everything from ctx immediately
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    __s32 sc_id = ctx->id;
    __u64 arg0 = ctx->args[0];    // ← must be before any branches
    __u64 arg1 = ctx->args[1];
    __u64 arg2 = ctx->args[2];
    
    // From here on, NEVER touch ctx again — use local copies
    // ... filter checks, map lookups, helpers ...
    
    e->args[0] = arg0;  // use saved copy
}
```

### String Capture via bpf_probe_read_user_str

Syscall string arguments (file paths) are pointers into the calling process's user-space memory. The kernel eBPF program cannot just dereference them — it must use a special BPF helper:

```c
// arg1 holds a pointer to a string in the calling process's memory
bpf_probe_read_user_str(e->str_arg, sizeof(e->str_arg), (void *)arg1);
```

This safely copies up to 128 bytes from user-space into the event buffer.

### Ring Buffer Memory is NOT Zeroed

`bpf_ringbuf_reserve` returns uninitialized memory. For non-path syscalls, `str_arg` contains garbage from previous events. The fix is in two places:

**Kernel side** — set the first byte to null:
```c
e->str_arg[0] = '\0';
```

**User-space side** — find the first null, don't trim from the end:
```go
// WRONG: TrimRight removes trailing nulls but leaves internal garbage
strArg := string(bytes.TrimRight(e.StrArg[:], "\x00"))

// RIGHT: find first null byte, take everything before it
if n := bytes.IndexByte(e.StrArg[:], 0); n > 0 {
    strArg = string(e.StrArg[:n])
}
```

### Known String-Arg Syscalls (argcapture.go)

22 syscalls are configured for string capture, all defined by **name** (not number):

```go
var knownStringArgs = map[string]uint8{
    "openat":     1,  // openat(dirfd, pathname, flags, mode)
    "execve":     0,  // execve(filename, argv, envp)
    "execveat":   1,  // execveat(dirfd, filename, argv, envp, flags)
    "unlinkat":   1,  // unlinkat(dirfd, pathname, flags)
    "faccessat":  1,  // faccessat(dirfd, pathname, mode)
    "statx":      1,  // statx(dirfd, pathname, flags, mask, buf)
    "chdir":      0,  // chdir(path)
    "mount":      0,  // mount(source, target, fstype, flags, data)
    // ... 14 more
}
```

At startup, `ConfigureArgCapture()` resolves each name to the arch-specific number via the syscall table and populates the BPF map. Syscalls that don't exist on the current architecture are silently skipped.

## Data Flow

```
Process calls openat(AT_FDCWD, "/etc/passwd", O_RDONLY)
    │
    │  CPU places args in registers (x0=AT_FDCWD, x1=ptr, x2=flags)
    ▼
Kernel fires raw_syscalls:sys_enter tracepoint
    │
    ▼
handle_sys_enter():
    1. Save ctx->args[0..2] into locals (before any branches!)
    2. Filter checks (PID, syscall allowlist)
    3. Reserve ring buffer event
    4. Fill pid, syscall_id, comm, args[0..2]
    5. Check str_arg_config map: openat → arg[1] is a string
    6. bpf_probe_read_user_str(str_arg, 128, arg1)
       reads "/etc/passwd" from the process's memory
    7. Submit event to ring buffer
    │
    ▼
User-space reads event:
    args = [18446744073709551516, <ptr>, 0]
            (AT_FDCWD as uint64)
    str_arg = "/etc/passwd"
```

## Example Output

**Text format:**
```
15:53:13 pid=63990  syscall=openat    ( 56) comm=ls   path=/etc/ld.so.cache
15:53:13 pid=63990  syscall=openat    ( 56) comm=ls   path=/usr/lib/aarch64-linux-gnu/libselinux.so.1
15:53:13 pid=63990  syscall=mmap      (222) comm=ls
15:53:13 pid=63990  syscall=execve    (221) comm=bash  path=/usr/bin/cat
```

**JSON format:**
```json
{
  "syscall_name": "openat",
  "syscall_id": 56,
  "pid": 63990,
  "comm": "ls",
  "args": [18446744073709551516, 271447714891392, 524288],
  "str_arg": "/etc/ld.so.cache"
}
```

## Design Decisions

| Decision | Why |
|----------|-----|
| BPF map for string arg config | Keeps eBPF C code architecture-independent. User-space resolves names → numbers. |
| Save ctx fields at function top | BPF verifier rejects ctx access after branches/helpers mark the register "modified" |
| Switch statement for arg index | Bounded switch/case always satisfies the verifier; variable index access may not |
| 128-byte string buffer | Covers 99% of file paths. Longer paths are truncated, not dropped. |
| Ring buffer increased to 1 MB | Events grew from 24 → 176 bytes. 1 MB holds ~5900 events — comfortable for burst traffic. |
| `bytes.IndexByte` not `TrimRight` | Ring buffer memory is uninitialized. IndexByte finds the first null; TrimRight only strips from the end. |
| Only capture args[0..2] | Most syscalls use 3-4 meaningful args. Capturing all 6 adds 24 bytes per event for rarely-useful data. |

## What You Learn

1. **The BPF verifier is a static analyzer.** It traces every possible execution path and rejects programs where it can't prove memory safety. "Modified ctx ptr" means it lost confidence that the register still points to the original tracepoint context. This is security — a kernel crash from a bad pointer would be catastrophic.

2. **`bpf_probe_read_user_str` bridges the user/kernel boundary.** A kernel program can't dereference user-space pointers directly (they're in a different address space / page table). This helper safely copies the string, returning an error if the pointer is invalid. It's the eBPF equivalent of `copy_from_user()`.

3. **BPF maps decouple kernel logic from user-space configuration.** The same eBPF bytecode works on aarch64, x86_64, and any future architecture — user-space adapts at runtime by writing the correct values into maps. This is the standard eBPF pattern for configurable behavior.

4. **Uninitialized memory is a real production bug category.** Ring buffers, memory pools, and arena allocators often return uninitialized memory for performance. Always initialize what you use, and parse defensively (find the first null, don't assume everything after your data is clean).

5. **You can see everything a process does.** With arg capture, `ls /tmp` reveals the full story: dynamic linker opens `/etc/ld.so.cache`, loads `libselinux.so.1`, `libgcc_s.so.1`, `libc.so.6`, reads `/proc/filesystems`, reads locale files, then finally opens `/tmp`. This is the kind of visibility that makes eBPF invaluable for debugging and security.
