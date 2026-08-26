//go:build ignore

// KernelLens — the KERNEL half. Runs inside the kernel at the tripwire.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

// ── EVENT STRUCT ───────────────────────────────────────────────────────
// event_type: 0 = sys_enter, 1 = sys_exit
struct event {
    __u32 pid;
    __s32 syscall_id;
    __u8  comm[16];
    __u64 args[3];          // first 3 raw syscall arguments (enter only)
    __u8  str_arg[128];     // captured string argument (enter only)
    __s64 ret_val;          // return value (exit only)
    __u64 duration_ns;      // syscall duration in nanoseconds (exit only)
    __u8  event_type;       // 0 = enter, 1 = exit
    __u8  _pad[7];          // alignment padding
};

struct event *unused_event __attribute__((unused));

// ── FILTER MAPS ────────────────────────────────────────────────────────
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} config_pid SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 512);
    __type(key, __s32);
    __type(value, __u8);
} filter_syscalls SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8);
} filter_syscalls_active SEC(".maps");

// ── ARGUMENT CAPTURE MAP ───────────────────────────────────────────────
// Populated by user-space: syscall_id → arg index to read as string.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __s32);
    __type(value, __u8);
} str_arg_config SEC(".maps");

// ── PERFORMANCE MAPS ──────────────────────────────────────────────────
// Per-CPU drop counter: incremented when ring buffer is full.
// Per-CPU avoids atomic contention across cores on the hot path.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} drop_counter SEC(".maps");

// Per-CPU event counter: total events the kernel saw BEFORE filtering.
// Lets user-space know the real syscall pressure on the system.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} kernel_event_counter SEC(".maps");

// Sample rate config: emit every Nth event (0 or 1 = no sampling).
// Written by user-space, read-only from kernel side.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} config_sample_rate SEC(".maps");

// Per-CPU sample counter: for modulo check without cross-CPU contention.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} sample_counter SEC(".maps");

// ── LATENCY TRACKING MAPS ──────────────────────────────────────────────
// Latency mode config flag: set by user-space to enable sys_exit tracking.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8);
} config_latency SEC(".maps");

// Entry timestamps: key = pid_tgid (full 64-bit, so threads don't collide).
// On sys_enter, store bpf_ktime_get_ns(). On sys_exit, compute duration.
// Entries are deleted on exit to prevent leaks from short-lived processes.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u64);
    __type(value, __u64);
} entry_timestamps SEC(".maps");

// ── RING BUFFER (1 MB for larger events with args) ─────────────────────
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1024 * 1024);
} events SEC(".maps");

// ── TRACEPOINT HANDLER ─────────────────────────────────────────────────
SEC("tracepoint/raw_syscalls/sys_enter")
int handle_sys_enter(struct trace_event_raw_sys_enter *ctx)
{
    // ════════════════════════════════════════════════════════════════════
    // CRITICAL: read ALL ctx fields FIRST, before any branches, map
    // lookups, or helper calls. The BPF verifier tracks the ctx pointer
    // register. After branches and helpers, it may consider ctx
    // "modified" and reject further field access. Saving into locals
    // here means we never touch ctx again after this block.
    // ════════════════════════════════════════════════════════════════════
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    __s32 sc_id = ctx->id;
    __u64 arg0 = ctx->args[0];
    __u64 arg1 = ctx->args[1];
    __u64 arg2 = ctx->args[2];

    // ── Count every syscall the kernel sees (before any filtering) ────
    __u32 zero = 0;
    __u64 *total_cnt = bpf_map_lookup_elem(&kernel_event_counter, &zero);
    if (total_cnt)
        (*total_cnt)++;   // per-CPU — no atomics needed

    // ── PID filter ─────────────────────────────────────────────────────
    __u32 key = 0;
    __u32 *target_pid = bpf_map_lookup_elem(&config_pid, &key);
    if (target_pid && *target_pid != 0 && pid != *target_pid)
        return 0;

    // ── Syscall allowlist filter ───────────────────────────────────────
    __u8 *active = bpf_map_lookup_elem(&filter_syscalls_active, &key);
    if (active && *active) {
        if (!bpf_map_lookup_elem(&filter_syscalls, &sc_id))
            return 0;
    }

    // ── Sampling: only emit every Nth event (after filters pass) ──────
    __u32 *rate = bpf_map_lookup_elem(&config_sample_rate, &zero);
    if (rate && *rate > 1) {
        __u64 *s_cnt = bpf_map_lookup_elem(&sample_counter, &zero);
        if (s_cnt) {
            (*s_cnt)++;
            if (*s_cnt % *rate != 0)
                return 0;
        }
    }

    // ── Emit the event (track drops if ring buffer is full) ───────────
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        __u64 *drop_cnt = bpf_map_lookup_elem(&drop_counter, &zero);
        if (drop_cnt)
            (*drop_cnt)++;   // per-CPU — no atomics needed
        return 0;
    }

    e->pid = pid;
    e->syscall_id = sc_id;
    e->event_type = 0; // sys_enter
    e->ret_val = 0;
    e->duration_ns = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    // Use the saved copies — NOT ctx->args (ctx register may be invalid)
    e->args[0] = arg0;
    e->args[1] = arg1;
    e->args[2] = arg2;

    // ── String argument capture ────────────────────────────────────────
    // Check if this syscall has a string arg configured by user-space.
    // Use saved arg values as the user-space pointer to read from.
    e->str_arg[0] = '\0';
    __u8 *str_idx = bpf_map_lookup_elem(&str_arg_config, &sc_id);
    if (str_idx) {
        void *str_ptr = NULL;
        // Switch satisfies the verifier: it proves the index is bounded.
        switch (*str_idx) {
        case 0: str_ptr = (void *)arg0; break;
        case 1: str_ptr = (void *)arg1; break;
        case 2: str_ptr = (void *)arg2; break;
        }
        if (str_ptr)
            bpf_probe_read_user_str(e->str_arg, sizeof(e->str_arg), str_ptr);
    }

    bpf_ringbuf_submit(e, 0);

    // ── Store entry timestamp for latency tracking (if enabled) ────────
    __u8 *lat_enabled = bpf_map_lookup_elem(&config_latency, &zero);
    if (lat_enabled && *lat_enabled) {
        __u64 pid_tgid = bpf_get_current_pid_tgid();
        __u64 ts = bpf_ktime_get_ns();
        bpf_map_update_elem(&entry_timestamps, &pid_tgid, &ts, BPF_ANY);
    }

    return 0;
}

// ── SYS_EXIT HANDLER ──────────────────────────────────────────────────
// Only attached when --latency is enabled. Captures return values and
// computes syscall duration by looking up the entry timestamp.
SEC("tracepoint/raw_syscalls/sys_exit")
int handle_sys_exit(struct trace_event_raw_sys_exit *ctx)
{
    // Read ctx fields FIRST (same verifier rule as sys_enter)
    __s32 sc_id = (long)ctx->id;
    __s64 ret = ctx->ret;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    // ── Look up entry timestamp ───────────────────────────────────────
    __u64 *entry_ts = bpf_map_lookup_elem(&entry_timestamps, &pid_tgid);
    if (!entry_ts)
        return 0; // no matching enter (filtered out, or latency not enabled)

    __u64 duration = bpf_ktime_get_ns() - *entry_ts;

    // Delete the entry to prevent hash map leak from short-lived processes
    bpf_map_delete_elem(&entry_timestamps, &pid_tgid);

    // ── PID filter (same as sys_enter) ────────────────────────────────
    __u32 key = 0;
    __u32 *target_pid = bpf_map_lookup_elem(&config_pid, &key);
    if (target_pid && *target_pid != 0 && pid != *target_pid)
        return 0;

    // ── Syscall allowlist (same as sys_enter) ─────────────────────────
    __u8 *active = bpf_map_lookup_elem(&filter_syscalls_active, &key);
    if (active && *active) {
        if (!bpf_map_lookup_elem(&filter_syscalls, &sc_id))
            return 0;
    }

    // ── Emit exit event ───────────────────────────────────────────────
    __u32 zero = 0;
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        __u64 *drop_cnt = bpf_map_lookup_elem(&drop_counter, &zero);
        if (drop_cnt)
            (*drop_cnt)++;
        return 0;
    }

    e->pid = pid;
    e->syscall_id = sc_id;
    e->event_type = 1; // sys_exit
    e->ret_val = ret;
    e->duration_ns = duration;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    // Exit events don't carry args or str_arg
    e->args[0] = 0;
    e->args[1] = 0;
    e->args[2] = 0;
    e->str_arg[0] = '\0';

    bpf_ringbuf_submit(e, 0);
    return 0;
}
