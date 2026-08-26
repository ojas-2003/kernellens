//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"time"
)

// Event is the user-space representation of a kernel syscall event.
// This struct decouples our output layer from the bpf-generated struct,
// so formatters never depend on kernel/eBPF internals.
type Event struct {
	Timestamp   time.Time `json:"timestamp"`
	PID         uint32    `json:"pid"`
	SyscallID   int32     `json:"syscall_id"`
	SyscallName string    `json:"syscall_name"`
	Comm        string    `json:"comm"`
	Args        [3]uint64 `json:"args"`
	StrArg      string    `json:"str_arg,omitempty"`
	Alert       string    `json:"alert,omitempty"`
	EventType   uint8     `json:"event_type"`             // 0=enter, 1=exit
	RetVal      int64     `json:"ret_val,omitempty"`       // syscall return value (exit only)
	DurationNs  uint64    `json:"duration_ns,omitempty"`   // syscall latency in ns (exit only)
}

// Formatter defines how events are rendered for output.
// Any new output format (CSV, logfmt, etc.) just implements this interface.
type Formatter interface {
	Format(event Event) string
}

// TextFormatter outputs human-readable log lines.
type TextFormatter struct{}

func (f *TextFormatter) Format(event Event) string {
	// Exit events: show return value and latency
	if event.EventType == 1 {
		base := fmt.Sprintf("%s pid=%-6d syscall=%-18s (%3d) comm=%s  ret=%d  latency=%s",
			event.Timestamp.Format("15:04:05.000"),
			event.PID, event.SyscallName, event.SyscallID, event.Comm,
			event.RetVal, formatDuration(event.DurationNs))
		if event.Alert != "" {
			return fmt.Sprintf("[ALERT] [EXIT] %s  !! %s", base, event.Alert)
		}
		return fmt.Sprintf("[EXIT]  %s", base)
	}

	// Enter events: original format
	base := fmt.Sprintf("%s pid=%-6d syscall=%-18s (%3d) comm=%s",
		event.Timestamp.Format("15:04:05.000"),
		event.PID, event.SyscallName, event.SyscallID, event.Comm)

	if event.StrArg != "" {
		base = fmt.Sprintf("%s  path=%s", base, event.StrArg)
	}
	if event.Alert != "" {
		return fmt.Sprintf("[ALERT] %s  !! %s", base, event.Alert)
	}
	return base
}

// formatDuration converts nanoseconds to a human-readable duration.
func formatDuration(ns uint64) string {
	if ns < 1000 {
		return fmt.Sprintf("%dns", ns)
	}
	if ns < 1_000_000 {
		return fmt.Sprintf("%.1fµs", float64(ns)/1000)
	}
	if ns < 1_000_000_000 {
		return fmt.Sprintf("%.2fms", float64(ns)/1_000_000)
	}
	return fmt.Sprintf("%.2fs", float64(ns)/1_000_000_000)
}

// JSONFormatter outputs one JSON object per line (JSONL/NDJSON format).
type JSONFormatter struct{}

func (f *JSONFormatter) Format(event Event) string {
	b, err := json.Marshal(event)
	if err != nil {
		return fmt.Sprintf(`{"error":"%s"}`, err)
	}
	return string(b)
}
