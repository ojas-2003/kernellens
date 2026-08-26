//go:build linux

package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// ── ANSI escape codes ─────────────────────────────────────────────────
// No external TUI library needed. Terminals understand these sequences
// natively — this is how htop, top, and every terminal UI works under
// the hood.
const (
	ansiClear     = "\033[2J"     // clear entire screen
	ansiHome      = "\033[H"      // move cursor to top-left
	ansiBold      = "\033[1m"     // bold text
	ansiReset     = "\033[0m"     // reset all formatting
	ansiRed       = "\033[31m"    // red foreground
	ansiGreen     = "\033[32m"    // green foreground
	ansiYellow    = "\033[33m"    // yellow foreground
	ansiCyan      = "\033[36m"    // cyan foreground
	ansiDim       = "\033[2m"     // dim/faint text
	ansiHideCur   = "\033[?25l"   // hide cursor
	ansiShowCur   = "\033[?25h"   // show cursor
)

const (
	dashTopN       = 10  // show top N syscalls and processes
	dashAlertMax   = 8   // keep last N alerts in the ring buffer
	dashBarMaxWidth = 25 // max width of bar chart bars
)

// Dashboard is a live terminal UI that aggregates events and renders
// a refreshing summary. It replaces the scrolling event log with a
// fixed-layout display showing top syscalls, top processes, recent
// alerts, and performance stats.
type Dashboard struct {
	mu        sync.Mutex
	startTime time.Time
	objs      *bpfObjects // for reading per-CPU perf counters

	// Aggregated counts
	syscallCounts map[int32]int64
	syscallNames  map[int32]string
	commCounts    map[string]int64
	totalEvents   int64

	// Alert ring buffer
	alerts    []string
	alertHead int

	// Perf data (updated each render tick from kernel counters)
	kernelEvents   uint64
	droppedTotal   uint64
	eventsPerSec   float64
	dropsPerSec    float64
	dropRate       float64
	lastKernEvents uint64
	lastDrops      uint64
	lastPerfTime   time.Time

	// Filter info for display
	filterInfo string
}

// NewDashboard creates a new dashboard with the given filter description.
func NewDashboard(filterInfo string, objs *bpfObjects) *Dashboard {
	now := time.Now()
	return &Dashboard{
		startTime:     now,
		objs:          objs,
		syscallCounts: make(map[int32]int64),
		syscallNames:  make(map[int32]string),
		commCounts:    make(map[string]int64),
		alerts:        make([]string, 0, dashAlertMax),
		lastPerfTime:  now,
		filterInfo:    filterInfo,
	}
}

// RecordEvent feeds an event into the dashboard aggregation.
func (d *Dashboard) RecordEvent(event Event) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.syscallCounts[event.SyscallID]++
	if event.SyscallName != "" {
		d.syscallNames[event.SyscallID] = event.SyscallName
	}
	d.commCounts[event.Comm]++
	d.totalEvents++

	if event.Alert != "" {
		line := fmt.Sprintf("%s pid=%-6d comm=%-16s %s",
			event.Timestamp.Format("15:04:05"), event.PID, event.Comm, event.Alert)
		if len(d.alerts) < dashAlertMax {
			d.alerts = append(d.alerts, line)
		} else {
			d.alerts[d.alertHead] = line
		}
		d.alertHead = (d.alertHead + 1) % dashAlertMax
	}
}

// refreshPerf reads kernel per-CPU counters and calculates rates.
// Called inside the render loop (holding the lock).
func (d *Dashboard) refreshPerf() {
	now := time.Now()
	ke := readPerCPUSum(d.objs.KernelEventCounter)
	dr := readPerCPUSum(d.objs.DropCounter)

	dt := now.Sub(d.lastPerfTime).Seconds()
	if dt > 0 {
		d.eventsPerSec = float64(ke-d.lastKernEvents) / dt
		d.dropsPerSec = float64(dr-d.lastDrops) / dt
	}
	if ke > 0 {
		d.dropRate = float64(dr) / float64(ke) * 100
	}

	d.kernelEvents = ke
	d.droppedTotal = dr
	d.lastKernEvents = ke
	d.lastDrops = dr
	d.lastPerfTime = now
}

// Render draws the dashboard to the terminal.
func (d *Dashboard) Render() {
	d.mu.Lock()
	defer d.mu.Unlock()

	var b strings.Builder
	w := 70 // dashboard width

	// Move to top-left (don't clear — reduces flicker)
	b.WriteString(ansiHome)

	uptime := time.Since(d.startTime).Truncate(time.Second)

	// ── Header ─────────────────────────────────────────────────────
	b.WriteString(ansiBold + ansiCyan)
	b.WriteString(boxLine("═", w))
	b.WriteString(fmt.Sprintf("  KernelLens Dashboard    %s    uptime: %s\n", version, uptime))
	if d.filterInfo != "" {
		b.WriteString(fmt.Sprintf("  %s\n", d.filterInfo))
	}
	b.WriteString(boxLine("═", w))
	b.WriteString(ansiReset)

	// ── Performance ────────────────────────────────────────────────
	b.WriteString(ansiBold + "  PERFORMANCE\n" + ansiReset)

	dropColor := ansiGreen
	if d.dropRate > 1 {
		dropColor = ansiYellow
	}
	if d.dropRate > 10 {
		dropColor = ansiRed
	}

	b.WriteString(fmt.Sprintf("  Events/sec: %s%-8.0f%s  Drops/sec: %s%-6.0f%s  Drop rate: %s%.2f%%%s\n",
		ansiBold, d.eventsPerSec, ansiReset,
		ansiBold, d.dropsPerSec, ansiReset,
		dropColor+ansiBold, d.dropRate, ansiReset))
	b.WriteString(fmt.Sprintf("  Kernel total: %-12d  User total: %-12d  Dropped: %d\n",
		d.kernelEvents, d.totalEvents, d.droppedTotal))

	b.WriteString(ansiDim + boxLine("─", w) + ansiReset)

	// ── Top Syscalls ───────────────────────────────────────────────
	b.WriteString(ansiBold + "  TOP SYSCALLS" + ansiReset)
	b.WriteString(strings.Repeat(" ", 30))
	b.WriteString(ansiBold + "TOP PROCESSES\n" + ansiReset)

	topSyscalls := d.topSyscalls(dashTopN)
	topComms := d.topComms(dashTopN)

	maxSC := int64(1)
	if len(topSyscalls) > 0 {
		maxSC = topSyscalls[0].count
	}

	rows := dashTopN
	if len(topComms) > rows {
		rows = len(topComms)
	}

	for i := 0; i < rows; i++ {
		// Left column: syscall
		if i < len(topSyscalls) {
			sc := topSyscalls[i]
			barLen := int(float64(sc.count) / float64(maxSC) * dashBarMaxWidth)
			if barLen < 1 {
				barLen = 1
			}
			bar := strings.Repeat("█", barLen)
			b.WriteString(fmt.Sprintf("  %2d. %-14s %s%-*s%s %5d",
				i+1, sc.name, ansiCyan, dashBarMaxWidth, bar, ansiReset, sc.count))
		} else {
			b.WriteString(strings.Repeat(" ", 55))
		}

		// Right column: process
		if i < len(topComms) {
			cm := topComms[i]
			b.WriteString(fmt.Sprintf("  %2d. %-14s %d", i+1, cm.name, cm.count))
		}
		b.WriteString("\n")
	}

	b.WriteString(ansiDim + boxLine("─", w) + ansiReset)

	// ── Recent Alerts ──────────────────────────────────────────────
	b.WriteString(ansiBold + "  RECENT ALERTS")
	if len(d.alerts) == 0 {
		b.WriteString(ansiDim + "  (none)" + ansiReset)
	}
	b.WriteString("\n" + ansiReset)

	// Print alerts in reverse-chronological order
	alertOrder := d.alertsOrdered()
	for i, a := range alertOrder {
		if i >= dashAlertMax {
			break
		}
		b.WriteString(ansiRed + "  " + a + ansiReset + "\n")
	}
	// Pad remaining lines so the screen stays stable
	for i := len(alertOrder); i < dashAlertMax; i++ {
		b.WriteString("\n")
	}

	b.WriteString(ansiDim + boxLine("═", w) + ansiReset)
	b.WriteString(ansiDim + "  Press Ctrl-C to stop\n" + ansiReset)

	os.Stderr.WriteString(b.String())
}

// StartRenderLoop runs the dashboard renderer on a timer in a goroutine.
func (d *Dashboard) StartRenderLoop(interval time.Duration, stop <-chan struct{}) {
	// Initial draw
	os.Stderr.WriteString(ansiClear + ansiHideCur)
	d.Render()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	defer os.Stderr.WriteString(ansiShowCur + "\n")

	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			// Read kernel perf counters before rendering
			d.mu.Lock()
			d.refreshPerf()
			d.mu.Unlock()
			d.Render()
		}
	}
}

// ── Helpers ────────────────────────────────────────────────────────────

type counted struct {
	name  string
	count int64
}

func (d *Dashboard) topSyscalls(n int) []counted {
	items := make([]counted, 0, len(d.syscallCounts))
	for id, cnt := range d.syscallCounts {
		name := d.syscallNames[id]
		if name == "" {
			name = fmt.Sprintf("syscall(%d)", id)
		}
		items = append(items, counted{name, cnt})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].count > items[j].count })
	if len(items) > n {
		items = items[:n]
	}
	return items
}

func (d *Dashboard) topComms(n int) []counted {
	items := make([]counted, 0, len(d.commCounts))
	for name, cnt := range d.commCounts {
		items = append(items, counted{name, cnt})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].count > items[j].count })
	if len(items) > n {
		items = items[:n]
	}
	return items
}

func (d *Dashboard) alertsOrdered() []string {
	if len(d.alerts) < dashAlertMax {
		// Not yet wrapped — return in reverse order
		result := make([]string, len(d.alerts))
		for i, a := range d.alerts {
			result[len(d.alerts)-1-i] = a
		}
		return result
	}
	// Wrapped — read from head backwards
	result := make([]string, dashAlertMax)
	for i := 0; i < dashAlertMax; i++ {
		idx := (d.alertHead - 1 - i + dashAlertMax) % dashAlertMax
		result[i] = d.alerts[idx]
	}
	return result
}

func boxLine(ch string, width int) string {
	return "  " + strings.Repeat(ch, width) + "\n"
}
