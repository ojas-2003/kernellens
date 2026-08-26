//go:build linux

package main

import (
	"fmt"
	"log"
	"sync"
	"time"
)

// suspiciousSyscalls lists syscall names that are security-relevant.
// These always generate alerts regardless of baseline state.
// The names are architecture-independent — resolved to IDs at startup.
var suspiciousSyscalls = map[string]string{
	"ptrace":             "process tracing/injection — used by debuggers and malware",
	"memfd_create":       "creates anonymous file in memory — fileless malware technique",
	"process_vm_readv":   "reads another process's memory",
	"process_vm_writev":  "writes to another process's memory",
	"init_module":        "loads a kernel module — can rootkit the system",
	"finit_module":       "loads a kernel module from fd — can rootkit the system",
	"delete_module":      "unloads a kernel module",
	"kexec_load":         "replaces the running kernel",
	"kexec_file_load":    "replaces the running kernel (fd variant)",
	"bpf":                "loads BPF programs — powerful kernel instrumentation",
	"userfaultfd":        "user-space page fault handling — used in container escapes",
	"perf_event_open":    "opens a performance monitoring event",
	"mount":              "mounts a filesystem — potential privilege escalation",
	"umount2":            "unmounts a filesystem",
	"pivot_root":         "changes the root filesystem",
	"chroot":             "changes the root directory",
	"setns":              "enters a namespace — container escape vector",
	"unshare":            "creates new namespaces",
	"clone3":             "creates processes with fine-grained namespace control",
	"reboot":             "reboots the system",
}

// BaselineEngine tracks the "normal" syscall profile of processes and
// detects deviations.
//
// Two modes:
//   - Learning (--baseline 30s): records all syscalls per process name.
//     Events still printed normally, engine just observes.
//   - Detection (after baseline period, or always for suspicious): checks
//     each event against the baseline. New syscalls or suspicious calls
//     get an alert string attached.
type BaselineEngine struct {
	mu         sync.RWMutex
	learning   bool
	learnUntil time.Time

	// comm → set of syscall IDs observed during baseline
	profiles map[string]map[int32]struct{}

	// Suspicious syscall IDs → human description (resolved from names at startup)
	suspicious map[int32]string

	// Every syscall ID observed (for seccomp profile generation)
	allSyscalls map[int32]struct{}
}

// NewBaselineEngine creates a new engine. If baselineDuration > 0, it starts
// in learning mode. Suspicious syscall names are resolved to IDs via the table.
func NewBaselineEngine(baselineDuration time.Duration, table SyscallTable) *BaselineEngine {
	b := &BaselineEngine{
		profiles:    make(map[string]map[int32]struct{}),
		suspicious:  make(map[int32]string),
		allSyscalls: make(map[int32]struct{}),
	}

	// Resolve suspicious syscall names to arch-specific IDs
	resolved := 0
	for name, reason := range suspiciousSyscalls {
		id, ok := table.LookupID(name)
		if !ok {
			continue // doesn't exist on this arch
		}
		b.suspicious[id] = reason
		resolved++
	}
	log.Printf("anomaly: %d suspicious syscalls configured for this arch", resolved)

	// Start in learning mode if requested
	if baselineDuration > 0 {
		b.learning = true
		b.learnUntil = time.Now().Add(baselineDuration)
		log.Printf("anomaly: LEARNING mode for %s — building baseline...", baselineDuration)
	}

	return b
}

// Process analyzes an event and returns an alert string.
// Empty string = no alert. Non-empty = attach to the event's Alert field.
func (b *BaselineEngine) Process(event Event) string {
	b.mu.Lock()

	// Always track all syscalls (for seccomp generation)
	b.allSyscalls[event.SyscallID] = struct{}{}

	// Check if learning period has expired
	if b.learning && time.Now().After(b.learnUntil) {
		b.learning = false
		total := 0
		for _, profile := range b.profiles {
			total += len(profile)
		}
		log.Printf("anomaly: DETECTION mode — baseline has %d unique (comm, syscall) pairs across %d processes",
			total, len(b.profiles))
		b.mu.Unlock()
		// Re-process this event in detection mode
		return b.Process(event)
	}

	// During learning: record the syscall for this process
	if b.learning {
		if b.profiles[event.Comm] == nil {
			b.profiles[event.Comm] = make(map[int32]struct{})
		}
		b.profiles[event.Comm][event.SyscallID] = struct{}{}
		b.mu.Unlock()
		return ""
	}

	b.mu.Unlock()

	// ── Detection mode ──────────────────────────────────────────────
	alerts := []string{}

	// Check 1: suspicious syscall (always, regardless of baseline)
	b.mu.RLock()
	if reason, ok := b.suspicious[event.SyscallID]; ok {
		alerts = append(alerts, fmt.Sprintf("SUSPICIOUS: %s — %s", event.SyscallName, reason))
	}

	// Check 2: new syscall not seen during baseline
	if len(b.profiles) > 0 { // only if we had a baseline
		profile, commKnown := b.profiles[event.Comm]
		if !commKnown {
			alerts = append(alerts, fmt.Sprintf("NEW PROCESS: %q was not seen during baseline", event.Comm))
		} else if _, seen := profile[event.SyscallID]; !seen {
			alerts = append(alerts, fmt.Sprintf("NEW SYSCALL: %s (%d) not seen during baseline for %q",
				event.SyscallName, event.SyscallID, event.Comm))
		}
	}
	b.mu.RUnlock()

	if len(alerts) == 0 {
		return ""
	}
	// Join multiple alerts (a syscall can be both suspicious AND new)
	result := alerts[0]
	for _, a := range alerts[1:] {
		result += " | " + a
	}
	return result
}

// ObservedSyscalls returns all unique syscall IDs seen by the engine.
func (b *BaselineEngine) ObservedSyscalls() []int32 {
	b.mu.RLock()
	defer b.mu.RUnlock()
	ids := make([]int32, 0, len(b.allSyscalls))
	for id := range b.allSyscalls {
		ids = append(ids, id)
	}
	return ids
}
