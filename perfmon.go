//go:build linux

package main

import (
	"fmt"
	"log"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
)

// PerfMonitor periodically reads kernel-side performance counters (drop count,
// total kernel events) and logs a health summary. It also exposes the data
// via Prometheus metrics.
//
// Why this matters: without drop tracking, you have no idea if you're losing
// events. A system doing 200k syscalls/sec with a 1 MB ring buffer WILL drop
// events under load — but silently. PerfMonitor makes that visible.
type PerfMonitor struct {
	objs     *bpfObjects
	interval time.Duration
	stop     chan struct{}

	// Cumulative totals (updated each tick, exposed to Prometheus)
	totalKernelEvents atomic.Uint64
	totalDrops        atomic.Uint64
}

// NewPerfMonitor creates a monitor that reads kernel counters every `interval`.
// Pass 0 to disable periodic logging (counters still readable via metrics).
func NewPerfMonitor(objs *bpfObjects, interval time.Duration) *PerfMonitor {
	return &PerfMonitor{
		objs:     objs,
		interval: interval,
		stop:     make(chan struct{}),
	}
}

// Start launches the background monitoring goroutine.
func (p *PerfMonitor) Start() {
	if p.interval <= 0 {
		return
	}
	go p.run()
}

// Stop signals the monitor to exit.
func (p *PerfMonitor) Stop() {
	select {
	case p.stop <- struct{}{}:
	default:
	}
}

func (p *PerfMonitor) run() {
	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()

	var lastEvents, lastDrops uint64
	lastTime := time.Now()

	for {
		select {
		case <-p.stop:
			return
		case now := <-ticker.C:
			events := readPerCPUSum(p.objs.KernelEventCounter)
			drops := readPerCPUSum(p.objs.DropCounter)

			// Store cumulative totals for Prometheus
			p.totalKernelEvents.Store(events)
			p.totalDrops.Store(drops)

			// Update global metrics
			metricsKernelEventsSet(events)
			metricsDropsSet(drops)

			// Calculate rates since last tick
			dt := now.Sub(lastTime).Seconds()
			if dt > 0 {
				evtRate := float64(events-lastEvents) / dt
				dropRate := float64(drops-lastDrops) / dt
				dropPct := 0.0
				if events > lastEvents {
					dropPct = float64(drops-lastDrops) / float64(events-lastEvents) * 100
				}

				log.Printf("[PERF] events/sec=%.0f  drops/sec=%.0f  drop_rate=%.2f%%  total_kernel=%d  total_drops=%d",
					evtRate, dropRate, dropPct, events, drops)
			}

			lastEvents = events
			lastDrops = drops
			lastTime = now
		}
	}
}

// readPerCPUSum reads a BPF_MAP_TYPE_PERCPU_ARRAY map entry (key=0) and
// sums the values across all CPUs.
//
// Per-CPU maps return a slice of values — one per possible CPU. Each CPU
// writes only its own slot, so there's zero contention. User-space sums
// them for the global total. This is the standard pattern for high-frequency
// kernel counters.
func readPerCPUSum(m *ebpf.Map) uint64 {
	var values []uint64
	key := uint32(0)

	if err := m.Lookup(key, &values); err != nil {
		return 0
	}

	var sum uint64
	for _, v := range values {
		sum += v
	}
	return sum
}

// possibleCPUs returns the number of possible CPUs on the system.
// Per-CPU BPF maps have one slot per possible CPU (not just online CPUs).
func possibleCPUs() int {
	data, err := os.ReadFile("/sys/devices/system/cpu/possible")
	if err != nil {
		return 1
	}
	return parseCPURange(string(data))
}

// parseCPURange parses the Linux CPU range format.
// Examples: "0" → 1, "0-3" → 4, "0-7" → 8
func parseCPURange(s string) int {
	s = strings.TrimSpace(s)
	if s == "0" {
		return 1
	}
	var lo, hi int
	_, err := fmt.Sscanf(s, "%d-%d", &lo, &hi)
	if err != nil {
		return 1
	}
	return hi - lo + 1
}
