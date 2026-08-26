//go:build linux

package main

import (
	"fmt"
	"log"
	"net/http"
	"sync"
	"sync/atomic"
)

// -----------------------------------------------------------------------
// Lightweight Prometheus metrics — zero external dependencies.
//
// Prometheus scraping is just HTTP GET → plain text. We don't need the
// full client_golang library; we can emit the exposition format ourselves.
// This keeps the binary small and teaches how the protocol actually works.
//
// Format spec: https://prometheus.io/docs/instrumenting/exposition_formats/
// -----------------------------------------------------------------------

var (
	totalEvents atomic.Int64
	totalErrors atomic.Int64

	// Kernel-side counters (set by PerfMonitor from per-CPU BPF maps)
	kernelEventsTotal atomic.Uint64
	droppedTotal      atomic.Uint64

	syscallMu     sync.RWMutex
	syscallCounts = make(map[int32]int64)
)

// metricsEventInc increments the total event counter and the per-syscall counter.
func metricsEventInc(syscallID int32) {
	totalEvents.Add(1)
	syscallMu.Lock()
	syscallCounts[syscallID]++
	syscallMu.Unlock()
}

// metricsErrorsInc increments the error counter (decode failures, ring buffer errors).
func metricsErrorsInc() {
	totalErrors.Add(1)
}

// metricsKernelEventsSet updates the kernel-side event counter (from per-CPU BPF maps).
func metricsKernelEventsSet(n uint64) {
	kernelEventsTotal.Store(n)
}

// metricsDropsSet updates the kernel-side drop counter (from per-CPU BPF maps).
func metricsDropsSet(n uint64) {
	droppedTotal.Store(n)
}

// startMetricsServer launches an HTTP server exposing /metrics and /healthz.
func startMetricsServer(addr string) {
	mux := http.NewServeMux()

	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")

		// Total events counter
		fmt.Fprintf(w, "# HELP kernellens_events_total Total syscall events captured.\n")
		fmt.Fprintf(w, "# TYPE kernellens_events_total counter\n")
		fmt.Fprintf(w, "kernellens_events_total %d\n\n", totalEvents.Load())

		// Total errors counter
		fmt.Fprintf(w, "# HELP kernellens_errors_total Total event processing errors.\n")
		fmt.Fprintf(w, "# TYPE kernellens_errors_total counter\n")
		fmt.Fprintf(w, "kernellens_errors_total %d\n\n", totalErrors.Load())

		// Kernel-side total events (before filtering/sampling)
		fmt.Fprintf(w, "# HELP kernellens_kernel_events_total Total syscall events seen by the kernel (before filtering).\n")
		fmt.Fprintf(w, "# TYPE kernellens_kernel_events_total counter\n")
		fmt.Fprintf(w, "kernellens_kernel_events_total %d\n\n", kernelEventsTotal.Load())

		// Dropped events (ring buffer full)
		fmt.Fprintf(w, "# HELP kernellens_dropped_total Events dropped due to ring buffer being full.\n")
		fmt.Fprintf(w, "# TYPE kernellens_dropped_total counter\n")
		fmt.Fprintf(w, "kernellens_dropped_total %d\n\n", droppedTotal.Load())

		// Per-syscall breakdown
		fmt.Fprintf(w, "# HELP kernellens_events_by_syscall Events broken down by syscall ID.\n")
		fmt.Fprintf(w, "# TYPE kernellens_events_by_syscall counter\n")
		syscallMu.RLock()
		for id, count := range syscallCounts {
			fmt.Fprintf(w, "kernellens_events_by_syscall{syscall_id=\"%d\"} %d\n", id, count)
		}
		syscallMu.RUnlock()
	})

	// Health check endpoint for liveness probes (Kubernetes, systemd, etc.)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "ok")
	})

	log.Printf("metrics server listening on %s", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Printf("metrics server error: %v", err)
	}
}
