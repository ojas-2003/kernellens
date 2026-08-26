//go:build linux

package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"
)

// FilterConfig holds user-specified filter criteria.
type FilterConfig struct {
	PID      uint32   // 0 = capture all processes
	Syscalls []int32  // empty = capture all syscalls
	Comm     string   // "" = capture all commands (user-space filter)
}

// ParseSyscallFlag parses a comma-separated list of syscall IDs.
// Example: "59,1,0,257" → [59, 1, 0, 257]
func ParseSyscallFlag(s string) ([]int32, error) {
	if s == "" {
		return nil, nil
	}
	parts := strings.Split(s, ",")
	ids := make([]int32, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		n, err := strconv.ParseInt(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid syscall ID %q: %w", p, err)
		}
		ids = append(ids, int32(n))
	}
	return ids, nil
}

// ApplyKernelFilters populates the BPF maps with the user's filter criteria.
// This runs AFTER loadBpfObjects but BEFORE the tracepoint is attached,
// so no events are missed or incorrectly passed through.
func ApplyKernelFilters(objs *bpfObjects, cfg FilterConfig) error {
	// ── PID filter ─────────────────────────────────────────────────────
	if cfg.PID != 0 {
		key := uint32(0)
		if err := objs.ConfigPid.Put(key, cfg.PID); err != nil {
			return fmt.Errorf("setting PID filter: %w", err)
		}
		log.Printf("filter: PID = %d", cfg.PID)
	}

	// ── Syscall allowlist ──────────────────────────────────────────────
	if len(cfg.Syscalls) > 0 {
		// First, activate the filter flag
		key := uint32(0)
		active := uint8(1)
		if err := objs.FilterSyscallsActive.Put(key, active); err != nil {
			return fmt.Errorf("activating syscall filter: %w", err)
		}
		// Then, populate the allowlist map
		for _, sc := range cfg.Syscalls {
			val := uint8(1)
			if err := objs.FilterSyscalls.Put(sc, val); err != nil {
				return fmt.Errorf("adding syscall %d to allowlist: %w", sc, err)
			}
		}
		log.Printf("filter: syscalls = %v", cfg.Syscalls)
	}

	// Comm filter is applied user-side (in the event loop) since eBPF
	// string comparison is limited and fragile.
	if cfg.Comm != "" {
		log.Printf("filter: comm = %q (user-space)", cfg.Comm)
	}

	return nil
}

// MatchesCommFilter returns true if the event's comm matches the filter.
// Empty filter means "match everything".
func MatchesCommFilter(comm, filter string) bool {
	if filter == "" {
		return true
	}
	return comm == filter
}
